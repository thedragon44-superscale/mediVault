package middleware

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditEntry holds strictly non-PII audit metadata for audit_logs persistence.
type AuditEntry struct {
	OrgID      *uuid.UUID
	UserID     *uuid.UUID
	VaultID    *uuid.UUID
	Action     string
	IPHash     [32]byte
	StatusCode int
	Metadata   map[string]any
}

// AuditStore abstracts persistence of audit entries (backed by PostgreSQL in production).
type AuditStore interface {
	InsertAuditLog(ctx context.Context, entry AuditEntry) error
}

// PGAuditStore writes AuditEntry records into PostgreSQL audit_logs.
type PGAuditStore struct {
	pool *pgxpool.Pool
}

func NewPGAuditStore(pool *pgxpool.Pool) *PGAuditStore {
	return &PGAuditStore{pool: pool}
}

func (s *PGAuditStore) InsertAuditLog(ctx context.Context, e AuditEntry) error {
	meta := e.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO audit_logs (org_id, user_id, vault_id, action, ip_hash, status_code, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, e.OrgID, e.UserID, e.VaultID, e.Action, e.IPHash[:], e.StatusCode, metaJSON)
	return err
}

// HashIP returns an HMAC-SHA256 digest of the client IP so raw IPs are never stored.
func HashIP(hmacKey []byte, rawIP string) [32]byte {
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(strings.TrimSpace(rawIP)))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// ExtractClientIP extracts CF-Connecting-IP when behind Cloudflare Access, else RemoteAddr host.
func ExtractClientIP(r *http.Request, trustCFHeader bool) string {
	if trustCFHeader {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			return cfIP
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

// AuditLogger asynchronously persists IP-hashed audit events without blocking request handlers.
type AuditLogger struct {
	store         AuditStore
	ipHMACKey     []byte
	trustCFHeader bool
	queue         chan AuditEntry
	wg            sync.WaitGroup
	closeOnce     sync.Once
}

func NewAuditLogger(store AuditStore, ipHMACKey []byte, trustCFHeader bool) *AuditLogger {
	keyCopy := make([]byte, len(ipHMACKey))
	copy(keyCopy, ipHMACKey)
	al := &AuditLogger{
		store:         store,
		ipHMACKey:     keyCopy,
		trustCFHeader: trustCFHeader,
		queue:         make(chan AuditEntry, 1024),
	}
	al.wg.Add(1)
	go al.worker()
	return al
}

func (al *AuditLogger) worker() {
	defer al.wg.Done()
	for entry := range al.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := al.store.InsertAuditLog(ctx, entry); err != nil {
			log.Printf("audit log write failed (action=%s): %v", entry.Action, err)
		}
		cancel()
	}
}

// Close flushes pending audit entries and stops the background worker.
func (al *AuditLogger) Close() {
	al.closeOnce.Do(func() {
		close(al.queue)
		al.wg.Wait()
	})
}

// Record enqueues an explicit non-PII security event (e.g., auth failure, DEK re-grant).
func (al *AuditLogger) Record(r *http.Request, action string, vaultID *uuid.UUID, statusCode int, meta map[string]any) {
	entry := AuditEntry{
		Action:     action,
		VaultID:    vaultID,
		IPHash:     HashIP(al.ipHMACKey, ExtractClientIP(r, al.trustCFHeader)),
		StatusCode: statusCode,
		Metadata:   meta,
	}
	if claims, ok := ClaimsFromContext(r.Context()); ok {
		orgID := claims.OrgID
		userID := claims.UserID
		entry.OrgID = &orgID
		entry.UserID = &userID
	}
	select {
	case al.queue <- entry:
	default:
		log.Printf("audit queue full; dropped action=%s", action)
	}
}

// Middleware records HTTP route access with hashed client IP and status code.
func (al *AuditLogger) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		route := r.URL.Path
		if rctx := chi.RouteContext(r.Context()); rctx != nil {
			if pat := rctx.RoutePattern(); pat != "" {
				route = pat
			}
		}

		var vaultID *uuid.UUID
		if rawVault := chi.URLParam(r, "vaultID"); rawVault != "" {
			if parsed, err := uuid.Parse(rawVault); err == nil {
				vaultID = &parsed
			}
		}

		al.Record(r, r.Method+" "+route, vaultID, rec.status, nil)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wroteHeader {
		sr.status = code
		sr.wroteHeader = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(b)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}
