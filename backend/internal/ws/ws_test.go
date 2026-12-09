package ws

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	flatbuffers "github.com/google/flatbuffers/go"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
	"health-vault/backend/internal/wire"
)

type memWSStore struct {
	mu          sync.Mutex
	memberships map[uuid.UUID]map[uuid.UUID]bool // vaultID -> userID -> true
	seq         uint64
	records     map[uuid.UUID]BlobData
	chats       []BlobData
}

func newMemWSStore() *memWSStore {
	return &memWSStore{
		memberships: make(map[uuid.UUID]map[uuid.UUID]bool),
		records:     make(map[uuid.UUID]BlobData),
	}
}

func (m *memWSStore) addMember(vaultID, userID uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.memberships[vaultID] == nil {
		m.memberships[vaultID] = make(map[uuid.UUID]bool)
	}
	m.memberships[vaultID][userID] = true
}

func (m *memWSStore) IsVaultMember(_ context.Context, vaultID, userID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.memberships[vaultID][userID], nil
}

func (m *memWSStore) ListUserVaultIDs(_ context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []uuid.UUID
	for vid, users := range m.memberships {
		if users[userID] {
			out = append(out, vid)
		}
	}
	return out, nil
}

func (m *memWSStore) UpsertRecord(_ context.Context, b BlobData) (uint64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.records[b.ItemID]; ok && existing.VaultID != b.VaultID {
		return 0, 0, ErrForbidden
	}
	m.seq++
	b.SyncSeq = m.seq
	b.TimestampMs = time.Now().UTC().UnixMilli()
	m.records[b.ItemID] = b
	return b.SyncSeq, b.TimestampMs, nil
}

func (m *memWSStore) DeleteRecord(_ context.Context, b BlobData) (uint64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.records[b.ItemID]
	if !ok || existing.VaultID != b.VaultID {
		return 0, 0, ErrNotFound
	}
	m.seq++
	b.SyncSeq = m.seq
	b.Deleted = true
	b.TimestampMs = time.Now().UTC().UnixMilli()
	m.records[b.ItemID] = b
	return b.SyncSeq, b.TimestampMs, nil
}

func (m *memWSStore) InsertChatMessage(_ context.Context, b BlobData) (uint64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	b.SyncSeq = m.seq
	b.TimestampMs = time.Now().UTC().UnixMilli()
	m.chats = append(m.chats, b)
	return b.SyncSeq, b.TimestampMs, nil
}

func (m *memWSStore) FetchSyncBatch(_ context.Context, vaultID uuid.UUID, sinceSyncSeq uint64, limit int) ([]BlobData, uint64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []BlobData
	for _, r := range m.records {
		if r.VaultID == vaultID && r.SyncSeq > sinceSyncSeq {
			out = append(out, r)
		}
	}
	for _, c := range m.chats {
		if c.VaultID == vaultID && c.SyncSeq > sinceSyncSeq {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SyncSeq < out[j].SyncSeq })
	hasMore := false
	if limit > 0 && len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	latest := sinceSyncSeq
	if len(out) > 0 {
		latest = out[len(out)-1].SyncSeq
	}
	return out, latest, hasMore, nil
}

func buildSyncReqFrame(reqID string, vaultID uuid.UUID, since uint64) []byte {
	b := flatbuffers.NewBuilder(128)
	vidOff := b.CreateString(vaultID.String())
	wire.SyncReqStart(b)
	wire.SyncReqAddVaultId(b, vidOff)
	wire.SyncReqAddSinceSyncSeq(b, since)
	wire.SyncReqAddLimit(b, 50)
	reqOff := wire.SyncReqEnd(b)
	return finishEnvelope(b, wire.OpcodeSYNC_REQ, reqID, vaultID.String(), wire.WsPayloadSyncReq, reqOff)
}

func TestWSBinaryEnforcementAndVaultIsolation(t *testing.T) {
	store := newMemWSStore()
	tm := middleware.NewTokenManager([]byte(strings.Repeat("w", 32)), 15*time.Minute, 24*time.Hour)
	hub := NewHub(store, []string{"tauri://localhost"})

	orgID := uuid.New()
	adminID := uuid.New()
	momID := uuid.New()
	dadID := uuid.New()
	momVault := uuid.New()
	dadVault := uuid.New()

	store.addMember(momVault, adminID)
	store.addMember(momVault, momID)
	store.addMember(dadVault, adminID)
	store.addMember(dadVault, dadID)

	srv := httptest.NewServer(tm.RequireAuth(http.HandlerFunc(hub.HandleWS)))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	dialAs := func(uid uuid.UUID, role string) *websocket.Conn {
		tok, _, err := tm.IssueAccessToken(uid, orgID, role)
		if err != nil {
			t.Fatalf("issue token: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial ws: %v", err)
		}
		return c
	}

	// 1. Text/JSON frames are rejected immediately
	badConn := dialAs(momID, "patient")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = badConn.Write(ctx, websocket.MessageText, []byte(`{"forbidden":"json"}`))
	if _, _, err := badConn.Read(ctx); err == nil {
		t.Fatal("expected text frame connection closure")
	}
	_ = badConn.CloseNow()

	// 2. Connect Admin and Mom; Mom tries to SYNC_REQ Dad's vault -> 403 ERROR
	adminConn := dialAs(adminID, "admin")
	defer adminConn.CloseNow()
	momConn := dialAs(momID, "patient")
	defer momConn.CloseNow()

	if err := momConn.Write(ctx, websocket.MessageBinary, buildSyncReqFrame("r1", dadVault, 0)); err != nil {
		t.Fatalf("mom write sync req: %v", err)
	}
	msgType, raw, err := momConn.Read(ctx)
	if err != nil || msgType != websocket.MessageBinary {
		t.Fatalf("mom read error: %v type=%v", err, msgType)
	}
	env := wire.GetRootAsWsEnvelope(raw, 0)
	if env.Opcode() != wire.OpcodeERROR {
		t.Fatalf("expected ERROR for cross-vault sync, got opcode=%v", env.Opcode())
	}

	// 3. Admin sends CHAT_SEND to Mom's vault -> Admin gets ACK + CHAT_DELIVERED, Mom gets CHAT_DELIVERED
	chatBlob := BlobData{
		Kind:       wire.BlobKindCHAT,
		ItemID:     uuid.New(),
		VaultID:    momVault,
		SenderID:   adminID,
		SeqNum:     1,
		KeyEpoch:   1,
		Nonce:      bytes.Repeat([]byte{0x01}, 24),
		Ciphertext: []byte("encrypted-chat-payload"),
		Signature:  bytes.Repeat([]byte{0x02}, 64),
	}
	if err := adminConn.Write(ctx, websocket.MessageBinary, encodeBlobEnvelope(wire.OpcodeCHAT_SEND, "c1", chatBlob)); err != nil {
		t.Fatalf("admin send chat: %v", err)
	}

	_, momRaw, err := momConn.Read(ctx)
	if err != nil {
		t.Fatalf("mom read chat: %v", err)
	}
	momEnv := wire.GetRootAsWsEnvelope(momRaw, 0)
	if momEnv.Opcode() != wire.OpcodeCHAT_DELIVERED {
		t.Fatalf("expected CHAT_DELIVERED for mom, got %v", momEnv.Opcode())
	}

	// 4. BroadcastDocSyncUpdate reaches Mom for momVault
	docID := uuid.New()
	hub.BroadcastDocSyncUpdate(momVault, docID, "synced", time.Now())
	_, docRaw, err := momConn.Read(ctx)
	if err != nil {
		t.Fatalf("mom read doc sync update: %v", err)
	}
	docEnv := wire.GetRootAsWsEnvelope(docRaw, 0)
	if docEnv.Opcode() != wire.OpcodeDOC_SYNC_UPDATE {
		t.Fatalf("expected DOC_SYNC_UPDATE, got %v", docEnv.Opcode())
	}
}
