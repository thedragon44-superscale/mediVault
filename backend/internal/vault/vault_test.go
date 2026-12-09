package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
)

type memDocStore struct {
	mu      sync.Mutex
	members map[uuid.UUID]map[uuid.UUID]bool
	docs    map[uuid.UUID]*Document
}

func newMemDocStore() *memDocStore {
	return &memDocStore{
		members: make(map[uuid.UUID]map[uuid.UUID]bool),
		docs:    make(map[uuid.UUID]*Document),
	}
}

func (m *memDocStore) addMember(vaultID, userID uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.members[vaultID] == nil {
		m.members[vaultID] = make(map[uuid.UUID]bool)
	}
	m.members[vaultID][userID] = true
}

func (m *memDocStore) IsVaultMember(_ context.Context, vaultID, userID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.members[vaultID][userID], nil
}

func (m *memDocStore) InsertDocument(_ context.Context, d *Document) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d.CreatedAt = time.Now().UTC()
	cp := *d
	m.docs[d.ID] = &cp
	return nil
}

func (m *memDocStore) GetDocument(_ context.Context, vaultID, docID uuid.UUID) (*Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[docID]
	if !ok || d.VaultID != vaultID {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *memDocStore) GetDocumentByID(_ context.Context, docID uuid.UUID) (*Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[docID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *memDocStore) ListDocuments(_ context.Context, vaultID uuid.UUID) ([]Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Document
	for _, d := range m.docs {
		if d.VaultID == vaultID {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (m *memDocStore) SoftDeleteDocument(_ context.Context, vaultID, docID uuid.UUID) (*Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[docID]
	if !ok || d.VaultID != vaultID {
		return nil, ErrNotFound
	}
	delete(m.docs, docID)
	cp := *d
	return &cp, nil
}

func (m *memDocStore) ListPendingSync(_ context.Context, _ int) ([]Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Document
	for _, d := range m.docs {
		if d.SyncStatus == "pending" || d.SyncStatus == "failed" {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (m *memDocStore) UpdateSyncStatus(_ context.Context, docID uuid.UUID, status string, syncErr *string, syncedAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[docID]
	if !ok {
		return ErrNotFound
	}
	d.SyncStatus = status
	d.SyncError = syncErr
	d.SyncedAt = syncedAt
	return nil
}

type fakeMinIO struct {
	mu      sync.Mutex
	offline bool
	objects map[string][]byte
}

func (f *fakeMinIO) PutFile(_ context.Context, objectName, localFilePath string) error {
	f.mu.Lock()
	offline := f.offline
	f.mu.Unlock()
	if offline {
		return errors.New("minio unreachable")
	}
	data, err := os.ReadFile(localFilePath)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.objects[objectName] = data
	f.mu.Unlock()
	return nil
}

func (f *fakeMinIO) GetStream(_ context.Context, objectName string) (io.ReadCloser, error) {
	f.mu.Lock()
	data, ok := f.objects[objectName]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("object missing")
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

type fakeNotifier struct {
	mu       sync.Mutex
	statuses []string
}

func (n *fakeNotifier) BroadcastDocSyncUpdate(_, _ uuid.UUID, status string, _ time.Time) {
	n.mu.Lock()
	n.statuses = append(n.statuses, status)
	n.mu.Unlock()
}

func (n *fakeNotifier) hasStatus(target string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range n.statuses {
		if s == target {
			return true
		}
	}
	return false
}

func TestStreamingUploadDownloadACLAndOfflineMinIORecovery(t *testing.T) {
	store := newMemDocStore()
	minio := &fakeMinIO{offline: true, objects: make(map[string][]byte)}
	notifier := &fakeNotifier{}
	storageDir := t.TempDir()

	worker := NewSyncWorker(store, minio, notifier, storageDir, 50*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go worker.Run(ctx)

	tm := middleware.NewTokenManager([]byte(strings.Repeat("v", 32)), 15*time.Minute, 24*time.Hour)
	h := NewHandler(store, minio, worker, storageDir, 10<<20)

	r := chi.NewRouter()
	h.RegisterRoutes(r, tm.RequireAuth)

	orgID := uuid.New()
	momID := uuid.New()
	dadID := uuid.New()
	momVault := uuid.New()
	store.addMember(momVault, momID)

	momTok, _, _ := tm.IssueAccessToken(momID, orgID, "patient")
	dadTok, _, _ := tm.IssueAccessToken(dadID, orgID, "patient")

	docID := uuid.New()
	ciphertext := bytes.Repeat([]byte("ENC_PDF_CHUNK_"), 200)

	// 1. Upload while MinIO is offline -> succeeds via local SSD write-through
	req := httptest.NewRequest(http.MethodPost, "/api/vaults/"+momVault.String()+"/documents", bytes.NewReader(ciphertext))
	req.Header.Set("Authorization", "Bearer "+momTok)
	req.Header.Set(headerDocumentID, docID.String())
	req.Header.Set(headerVaultMeta, base64.StdEncoding.EncodeToString([]byte("enc-meta")))
	req.Header.Set(headerVaultNonce, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 24)))
	req.Header.Set(headerVaultSig, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 64)))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 upload, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Cross-vault isolation: Dad cannot download Mom's document
	req = httptest.NewRequest(http.MethodGet, "/api/vaults/"+momVault.String()+"/documents/"+docID.String(), nil)
	req.Header.Set("Authorization", "Bearer "+dadTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-vault download, got %d", rec.Code)
	}

	// 3. Mom downloads directly from local SSD even while MinIO is offline
	req = httptest.NewRequest(http.MethodGet, "/api/vaults/"+momVault.String()+"/documents/"+docID.String(), nil)
	req.Header.Set("Authorization", "Bearer "+momTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 download, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), ciphertext) {
		t.Fatal("downloaded ciphertext mismatch")
	}

	// 4. Wait for worker failure while offline, then bring MinIO back online and verify auto-sync
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !notifier.hasStatus("failed") {
		time.Sleep(15 * time.Millisecond)
	}
	if !notifier.hasStatus("failed") {
		t.Fatal("expected worker to broadcast 'failed' while MinIO offline")
	}

	minio.mu.Lock()
	minio.offline = false
	minio.mu.Unlock()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !notifier.hasStatus("synced") {
		time.Sleep(15 * time.Millisecond)
	}
	if !notifier.hasStatus("synced") {
		t.Fatal("expected worker to retry and broadcast 'synced' after MinIO reconnect")
	}
}
