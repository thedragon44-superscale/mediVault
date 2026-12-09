package vault

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
)

const (
	headerDocumentID = "X-Document-Id"
	headerVaultMeta  = "X-Vault-Meta"
	headerVaultNonce = "X-Vault-Nonce"
	headerVaultSig   = "X-Vault-Signature"
	headerKeyEpoch   = "X-Key-Epoch"
	headerSyncStatus = "X-Sync-Status"
)

// Handler serves authenticated HTTPS streaming upload/download for encrypted documents.
type Handler struct {
	store          Store
	objStore       ObjectStore
	worker         *SyncWorker
	storageDir     string
	maxUploadBytes int64
}

func NewHandler(store Store, objStore ObjectStore, worker *SyncWorker, storageDir string, maxUploadBytes int64) *Handler {
	return &Handler{
		store:          store,
		objStore:       objStore,
		worker:         worker,
		storageDir:     storageDir,
		maxUploadBytes: maxUploadBytes,
	}
}

func (h *Handler) RegisterRoutes(r chi.Router, requireAuth func(http.Handler) http.Handler) {
	r.Group(func(pr chi.Router) {
		pr.Use(requireAuth)
		pr.Post("/api/vaults/{vaultID}/documents", h.handleUpload)
		pr.Get("/api/vaults/{vaultID}/documents", h.handleList)
		pr.Get("/api/vaults/{vaultID}/documents/{docID}", h.handleDownload)
		pr.Delete("/api/vaults/{vaultID}/documents/{docID}", h.handleDelete)
	})
}

func (h *Handler) authorizeVault(w http.ResponseWriter, r *http.Request) (*middleware.Claims, uuid.UUID, bool) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, uuid.Nil, false
	}
	vaultID, err := uuid.Parse(chi.URLParam(r, "vaultID"))
	if err != nil {
		http.Error(w, "invalid vaultID", http.StatusBadRequest)
		return nil, uuid.Nil, false
	}
	isMember, err := h.store.IsVaultMember(r.Context(), vaultID, claims.UserID)
	if err != nil {
		http.Error(w, "acl check failed", http.StatusInternalServerError)
		return nil, uuid.Nil, false
	}
	if !isMember {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, uuid.Nil, false
	}
	return claims, vaultID, true
}

func (h *Handler) handleUpload(w http.ResponseWriter, r *http.Request) {
	claims, vaultID, ok := h.authorizeVault(w, r)
	if !ok {
		return
	}

	docID, err := uuid.Parse(strings.TrimSpace(r.Header.Get(headerDocumentID)))
	if err != nil {
		http.Error(w, "valid X-Document-Id UUID header required", http.StatusBadRequest)
		return
	}
	encMeta, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Header.Get(headerVaultMeta)))
	if err != nil || len(encMeta) == 0 {
		http.Error(w, "X-Vault-Meta base64 header required", http.StatusBadRequest)
		return
	}
	metaNonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Header.Get(headerVaultNonce)))
	if err != nil || len(metaNonce) != 24 {
		http.Error(w, "X-Vault-Nonce must be 24 bytes base64", http.StatusBadRequest)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Header.Get(headerVaultSig)))
	if err != nil || len(sig) != 64 {
		http.Error(w, "X-Vault-Signature must be 64 bytes base64", http.StatusBadRequest)
		return
	}
	keyEpoch := int32(1)
	if rawEpoch := strings.TrimSpace(r.Header.Get(headerKeyEpoch)); rawEpoch != "" {
		parsed, err := strconv.ParseInt(rawEpoch, 10, 32)
		if err != nil || parsed < 1 {
			http.Error(w, "invalid X-Key-Epoch", http.StatusBadRequest)
			return
		}
		keyEpoch = int32(parsed)
	}

	if err := os.MkdirAll(h.storageDir, 0o700); err != nil {
		http.Error(w, "storage unavailable", http.StatusInternalServerError)
		return
	}

	objectKey := uuid.New()
	tmpPath := filepath.Join(h.storageDir, ".tmp-"+objectKey.String())
	finalPath := LocalBlobPath(h.storageDir, objectKey)

	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		http.Error(w, "failed to allocate local blob", http.StatusInternalServerError)
		return
	}

	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.maxUploadBytes)
	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), r.Body)
	if err != nil {
		cleanupTmp()
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "document exceeds max upload size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to stream upload", http.StatusBadRequest)
		return
	}
	if written == 0 {
		cleanupTmp()
		http.Error(w, "empty document body", http.StatusBadRequest)
		return
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		http.Error(w, "failed to fsync local blob", http.StatusInternalServerError)
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "failed to close local blob", http.StatusInternalServerError)
		return
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "failed to commit local blob", http.StatusInternalServerError)
		return
	}

	digest := hasher.Sum(nil)
	doc := &Document{
		ID:               docID,
		VaultID:          vaultID,
		ObjectKey:        objectKey,
		EncryptedMeta:    encMeta,
		MetaNonce:        metaNonce,
		Signature:        sig,
		SenderID:         claims.UserID,
		KeyEpoch:         keyEpoch,
		ByteSize:         written,
		SHA256Ciphertext: digest,
		SyncStatus:       "pending",
	}

	if err := h.store.InsertDocument(r.Context(), doc); err != nil {
		_ = os.Remove(finalPath)
		http.Error(w, "failed to record document metadata", http.StatusInternalServerError)
		return
	}

	if h.worker != nil {
		h.worker.Enqueue(doc.ID)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(documentJSON(*doc))
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	_, vaultID, ok := h.authorizeVault(w, r)
	if !ok {
		return
	}
	docs, err := h.store.ListDocuments(r.Context(), vaultID)
	if err != nil {
		http.Error(w, "failed to list documents", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, documentJSON(d))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"documents": out})
}

func (h *Handler) handleDownload(w http.ResponseWriter, r *http.Request) {
	_, vaultID, ok := h.authorizeVault(w, r)
	if !ok {
		return
	}
	docID, err := uuid.Parse(chi.URLParam(r, "docID"))
	if err != nil {
		http.Error(w, "invalid docID", http.StatusBadRequest)
		return
	}

	doc, err := h.store.GetDocument(r.Context(), vaultID, docID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "document not found", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to load document", http.StatusInternalServerError)
		return
	}

	var stream io.ReadCloser
	localPath := LocalBlobPath(h.storageDir, doc.ObjectKey)
	if f, openErr := os.Open(localPath); openErr == nil {
		stream = f
	} else if h.objStore != nil {
		remote, remErr := h.objStore.GetStream(r.Context(), MinIOObjectName(doc.VaultID, doc.ObjectKey))
		if remErr != nil {
			http.Error(w, "encrypted blob unavailable", http.StatusBadGateway)
			return
		}
		stream = remote
	} else {
		http.Error(w, "encrypted blob unavailable", http.StatusNotFound)
		return
	}
	defer stream.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(doc.ByteSize, 10))
	w.Header().Set(headerDocumentID, doc.ID.String())
	w.Header().Set(headerVaultMeta, base64.StdEncoding.EncodeToString(doc.EncryptedMeta))
	w.Header().Set(headerVaultNonce, base64.StdEncoding.EncodeToString(doc.MetaNonce))
	w.Header().Set(headerVaultSig, base64.StdEncoding.EncodeToString(doc.Signature))
	w.Header().Set(headerKeyEpoch, strconv.FormatInt(int64(doc.KeyEpoch), 10))
	w.Header().Set(headerSyncStatus, doc.SyncStatus)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, stream)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	_, vaultID, ok := h.authorizeVault(w, r)
	if !ok {
		return
	}
	docID, err := uuid.Parse(chi.URLParam(r, "docID"))
	if err != nil {
		http.Error(w, "invalid docID", http.StatusBadRequest)
		return
	}
	doc, err := h.store.SoftDeleteDocument(r.Context(), vaultID, docID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "document not found", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to delete document", http.StatusInternalServerError)
		return
	}
	_ = os.Remove(LocalBlobPath(h.storageDir, doc.ObjectKey))
	w.WriteHeader(http.StatusNoContent)
}

func documentJSON(d Document) map[string]any {
	var syncedAt any
	if d.SyncedAt != nil {
		syncedAt = d.SyncedAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"document_id":       d.ID.String(),
		"vault_id":          d.VaultID.String(),
		"sender_id":         d.SenderID.String(),
		"encrypted_meta":    base64.StdEncoding.EncodeToString(d.EncryptedMeta),
		"meta_nonce":        base64.StdEncoding.EncodeToString(d.MetaNonce),
		"signature":         base64.StdEncoding.EncodeToString(d.Signature),
		"key_epoch":         d.KeyEpoch,
		"byte_size":         d.ByteSize,
		"sha256_ciphertext": base64.StdEncoding.EncodeToString(d.SHA256Ciphertext),
		"sync_status":       d.SyncStatus,
		"synced_at":         syncedAt,
		"created_at":        d.CreatedAt.UTC().Format(time.RFC3339),
	}
}
