package ws

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
	"health-vault/backend/internal/wire"
)

const (
	maxWSFrameBytes  = 2 << 20 // 2 MiB max encrypted WS frame
	outboundQueueCap = 128
	writeTimeout     = 10 * time.Second
)

type client struct {
	userID uuid.UUID
	orgID  uuid.UUID
	conn   *websocket.Conn
	send   chan []byte

	mu     sync.Mutex
	vaults map[uuid.UUID]struct{}
	closed bool
}

func (c *client) enqueue(frame []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	select {
	case c.send <- frame:
		return true
	default:
		return false
	}
}

func (c *client) close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.send)
	}
	c.mu.Unlock()
}

// Hub manages authenticated binary-only WebSocket clients strictly isolated per vault_id.
type Hub struct {
	store          Store
	originPatterns []string

	mu    sync.RWMutex
	rooms map[uuid.UUID]map[*client]struct{}
}

func NewHub(store Store, allowedOrigins []string) *Hub {
	patterns := make([]string, 0, len(allowedOrigins))
	for _, o := range allowedOrigins {
		// coder/websocket OriginPatterns matches host[:port], e.g. "localhost", "tauri.localhost"
		trimmed := strings.TrimSpace(o)
		trimmed = strings.TrimPrefix(trimmed, "https://")
		trimmed = strings.TrimPrefix(trimmed, "http://")
		trimmed = strings.TrimPrefix(trimmed, "tauri://")
		if trimmed != "" && trimmed != "*" {
			patterns = append(patterns, trimmed)
		}
	}
	return &Hub{
		store:          store,
		originPatterns: patterns,
		rooms:          make(map[uuid.UUID]map[*client]struct{}),
	}
}

func (h *Hub) subscribe(c *client, vaultID uuid.UUID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.rooms[vaultID]; !ok {
		h.rooms[vaultID] = make(map[*client]struct{})
	}
	h.rooms[vaultID][c] = struct{}{}

	c.mu.Lock()
	c.vaults[vaultID] = struct{}{}
	c.mu.Unlock()
}

func (h *Hub) unsubscribeAll(c *client) {
	c.mu.Lock()
	vids := make([]uuid.UUID, 0, len(c.vaults))
	for vid := range c.vaults {
		vids = append(vids, vid)
	}
	c.vaults = make(map[uuid.UUID]struct{})
	c.mu.Unlock()

	h.mu.Lock()
	for _, vid := range vids {
		if members, ok := h.rooms[vid]; ok {
			delete(members, c)
			if len(members) == 0 {
				delete(h.rooms, vid)
			}
		}
	}
	h.mu.Unlock()
	c.close()
}

func (h *Hub) broadcastVault(vaultID uuid.UUID, frame []byte) {
	h.mu.RLock()
	room := h.rooms[vaultID]
	targets := make([]*client, 0, len(room))
	for c := range room {
		targets = append(targets, c)
	}
	h.mu.RUnlock()

	for _, c := range targets {
		if !c.enqueue(frame) {
			_ = c.conn.Close(websocket.StatusPolicyViolation, "slow consumer")
		}
	}
}

// BroadcastDocSyncUpdate pushes a binary FlatBuffers DOC_SYNC_UPDATE frame to all active vault members.
func (h *Hub) BroadcastDocSyncUpdate(vaultID, documentID uuid.UUID, syncStatus string, syncedAt time.Time) {
	var tsMs int64
	if !syncedAt.IsZero() {
		tsMs = syncedAt.UTC().UnixMilli()
	}
	frame := encodeDocSyncUpdate(vaultID, documentID, syncStatus, tsMs)
	h.broadcastVault(vaultID, frame)
}

// HandleWS upgrades an authenticated HTTP request to a binary-only FlatBuffers WebSocket session.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	vaultIDs, err := h.store.ListUserVaultIDs(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, "failed to load vault memberships", http.StatusInternalServerError)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: h.originPatterns,
	})
	if err != nil {
		log.Printf("ws accept error: %v", err)
		return
	}
	conn.SetReadLimit(maxWSFrameBytes)

	c := &client{
		userID: claims.UserID,
		orgID:  claims.OrgID,
		conn:   conn,
		send:   make(chan []byte, outboundQueueCap),
		vaults: make(map[uuid.UUID]struct{}, len(vaultIDs)),
	}
	for _, vid := range vaultIDs {
		h.subscribe(c, vid)
	}
	defer func() {
		h.unsubscribeAll(c)
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go h.writePump(ctx, cancel, c)
	h.readPump(ctx, c)
}

func (h *Hub) writePump(ctx context.Context, cancel context.CancelFunc, c *client) {
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case frame, ok := <-c.send:
			if !ok {
				return
			}
			wCtx, wCancel := context.WithTimeout(ctx, writeTimeout)
			err := c.conn.Write(wCtx, websocket.MessageBinary, frame)
			wCancel()
			if err != nil {
				return
			}
		}
	}
}

func (h *Hub) readPump(ctx context.Context, c *client) {
	for {
		msgType, data, err := c.conn.Read(ctx)
		if err != nil {
			return
		}
		// Strict invariant: zero JSON/text frames over WebSockets.
		if msgType != websocket.MessageBinary {
			_ = c.conn.Close(websocket.StatusUnsupportedData, "binary flatbuffers frames only")
			return
		}

		env, err := decodeEnvelope(data)
		if err != nil {
			c.enqueue(encodeError("", "", http.StatusBadRequest, err.Error()))
			continue
		}

		h.dispatch(ctx, c, env)
	}
}

func (h *Hub) dispatch(ctx context.Context, c *client, env *decodedEnvelope) {
	switch env.Opcode {
	case wire.OpcodePING:
		c.enqueue(encodePong(env.RequestID))
		return

	case wire.OpcodeSYNC_REQ:
		if env.SyncReq == nil {
			c.enqueue(encodeError(env.RequestID, env.VaultID, http.StatusBadRequest, "missing SyncReq payload"))
			return
		}
		if !h.checkMembership(ctx, c, env.SyncReq.VaultID, env.RequestID) {
			return
		}
		// Ensure newly granted vaults are subscribed for subsequent broadcasts.
		h.subscribe(c, env.SyncReq.VaultID)

		blobs, latest, hasMore, err := h.store.FetchSyncBatch(ctx, env.SyncReq.VaultID, env.SyncReq.SinceSyncSeq, int(env.SyncReq.Limit))
		if err != nil {
			c.enqueue(encodeError(env.RequestID, env.SyncReq.VaultID.String(), http.StatusInternalServerError, "sync fetch failed"))
			return
		}
		c.enqueue(encodeSyncBatch(env.RequestID, env.SyncReq.VaultID, blobs, latest, hasMore))

	case wire.OpcodeRECORD_UPSERT:
		if env.Blob == nil || env.Blob.RecordType == "" {
			c.enqueue(encodeError(env.RequestID, env.VaultID, http.StatusBadRequest, "invalid RECORD_UPSERT blob"))
			return
		}
		if !h.validateBlobAccess(ctx, c, env.Blob, env.RequestID) {
			return
		}
		b := *env.Blob
		b.Kind = wire.BlobKindRECORD
		b.Deleted = false
		syncSeq, tsMs, err := h.store.UpsertRecord(ctx, b)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrForbidden) {
				status = http.StatusForbidden
			}
			c.enqueue(encodeError(env.RequestID, b.VaultID.String(), uint16(status), "record upsert failed"))
			return
		}
		b.SyncSeq = syncSeq
		b.TimestampMs = tsMs
		c.enqueue(encodeAck(env.RequestID, b.VaultID.String(), b.ItemID.String(), syncSeq))
		h.broadcastVault(b.VaultID, encodeBlobEnvelope(wire.OpcodeRECORD_UPSERT, "", b))

	case wire.OpcodeRECORD_DELETE:
		if env.Blob == nil {
			c.enqueue(encodeError(env.RequestID, env.VaultID, http.StatusBadRequest, "invalid RECORD_DELETE blob"))
			return
		}
		if !h.validateBlobAccess(ctx, c, env.Blob, env.RequestID) {
			return
		}
		b := *env.Blob
		b.Kind = wire.BlobKindTOMBSTONE
		b.Deleted = true
		syncSeq, tsMs, err := h.store.DeleteRecord(ctx, b)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrNotFound) {
				status = http.StatusNotFound
			}
			c.enqueue(encodeError(env.RequestID, b.VaultID.String(), uint16(status), "record delete failed"))
			return
		}
		b.SyncSeq = syncSeq
		b.TimestampMs = tsMs
		c.enqueue(encodeAck(env.RequestID, b.VaultID.String(), b.ItemID.String(), syncSeq))
		h.broadcastVault(b.VaultID, encodeBlobEnvelope(wire.OpcodeRECORD_DELETE, "", b))

	case wire.OpcodeCHAT_SEND:
		if env.Blob == nil {
			c.enqueue(encodeError(env.RequestID, env.VaultID, http.StatusBadRequest, "invalid CHAT_SEND blob"))
			return
		}
		if !h.validateBlobAccess(ctx, c, env.Blob, env.RequestID) {
			return
		}
		b := *env.Blob
		b.Kind = wire.BlobKindCHAT
		b.RecordType = ""
		b.Deleted = false
		syncSeq, tsMs, err := h.store.InsertChatMessage(ctx, b)
		if err != nil {
			c.enqueue(encodeError(env.RequestID, b.VaultID.String(), http.StatusInternalServerError, "chat persist failed"))
			return
		}
		b.SyncSeq = syncSeq
		b.TimestampMs = tsMs
		c.enqueue(encodeAck(env.RequestID, b.VaultID.String(), b.ItemID.String(), syncSeq))
		h.broadcastVault(b.VaultID, encodeBlobEnvelope(wire.OpcodeCHAT_DELIVERED, "", b))

	default:
		c.enqueue(encodeError(env.RequestID, env.VaultID, http.StatusBadRequest, "unsupported opcode"))
	}
}

func (h *Hub) checkMembership(ctx context.Context, c *client, vaultID uuid.UUID, reqID string) bool {
	ok, err := h.store.IsVaultMember(ctx, vaultID, c.userID)
	if err != nil {
		c.enqueue(encodeError(reqID, vaultID.String(), http.StatusInternalServerError, "acl check failed"))
		return false
	}
	if !ok {
		c.enqueue(encodeError(reqID, vaultID.String(), http.StatusForbidden, "not a member of vault"))
		return false
	}
	return true
}

func (h *Hub) validateBlobAccess(ctx context.Context, c *client, b *BlobData, reqID string) bool {
	if b.SenderID != c.userID {
		c.enqueue(encodeError(reqID, b.VaultID.String(), http.StatusForbidden, "sender_id mismatch"))
		return false
	}
	return h.checkMembership(ctx, c, b.VaultID, reqID)
}
