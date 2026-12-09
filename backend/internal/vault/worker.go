package vault

import (
	"context"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// ObjectStore abstracts encrypted blob replication to/from MinIO.
type ObjectStore interface {
	PutFile(ctx context.Context, objectName, localFilePath string) error
	GetStream(ctx context.Context, objectName string) (io.ReadCloser, error)
}

// SyncNotifier pushes DOC_SYNC_UPDATE frames over the binary WebSocket hub.
type SyncNotifier interface {
	BroadcastDocSyncUpdate(vaultID, documentID uuid.UUID, syncStatus string, syncedAt time.Time)
}

// MinIOObjectName builds a strictly opaque UUID-based object key (zero plaintext filenames).
func MinIOObjectName(vaultID, objectKey uuid.UUID) string {
	return vaultID.String() + "/" + objectKey.String()
}

// LocalBlobPath builds the local SSD write-through path using UUID object_key only.
func LocalBlobPath(storageDir string, objectKey uuid.UUID) string {
	return filepath.Join(storageDir, objectKey.String())
}

// MinIOStore implements ObjectStore using minio-go/v7.
type MinIOStore struct {
	client *minio.Client
	bucket string
}

func NewMinIOStore(endpoint, accessKey, secretKey, bucket string, useSSL bool) (*MinIOStore, error) {
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: useSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("init minio client: %w", err)
	}
	return &MinIOStore{
		client: client,
		bucket: bucket,
	}, nil
}

func (m *MinIOStore) EnsureBucket(ctx context.Context) error {
	exists, err := m.client.BucketExists(ctx, m.bucket)
	if err != nil {
		return err
	}
	if !exists {
		return m.client.MakeBucket(ctx, m.bucket, minio.MakeBucketOptions{})
	}
	return nil
}

func (m *MinIOStore) PutFile(ctx context.Context, objectName, localFilePath string) error {
	_, err := m.client.FPutObject(ctx, m.bucket, objectName, localFilePath, minio.PutObjectOptions{
		ContentType: "application/octet-stream",
	})
	return err
}

func (m *MinIOStore) GetStream(ctx context.Context, objectName string) (io.ReadCloser, error) {
	obj, err := m.client.GetObject(ctx, m.bucket, objectName, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	// Stat forces an immediate existence/connectivity check before streaming headers to the HTTP client.
	if _, err := obj.Stat(); err != nil {
		_ = obj.Close()
		return nil, err
	}
	return obj, nil
}

// SyncWorker replicates local SSD write-through ciphertext blobs to MinIO asynchronously.
type SyncWorker struct {
	store         Store
	objStore      ObjectStore
	notifier      SyncNotifier
	storageDir    string
	retryInterval time.Duration
	trigger       chan uuid.UUID
}

func NewSyncWorker(store Store, objStore ObjectStore, notifier SyncNotifier, storageDir string, retryInterval time.Duration) *SyncWorker {
	if retryInterval <= 0 {
		retryInterval = 30 * time.Second
	}
	return &SyncWorker{
		store:         store,
		objStore:      objStore,
		notifier:      notifier,
		storageDir:    storageDir,
		retryInterval: retryInterval,
		trigger:       make(chan uuid.UUID, 256),
	}
}

// Enqueue wakes the background sync worker for a newly uploaded document without blocking.
func (w *SyncWorker) Enqueue(docID uuid.UUID) {
	select {
	case w.trigger <- docID:
	default:
		// Periodic retry sweep will pick up pending rows if burst queue is full.
	}
}

// Run processes channel triggers and periodically sweeps pending/failed uploads until ctx cancels.
func (w *SyncWorker) Run(ctx context.Context) {
	w.drainPending(ctx)

	ticker := time.NewTicker(w.retryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case docID := <-w.trigger:
			doc, err := w.store.GetDocumentByID(ctx, docID)
			if err != nil {
				continue
			}
			if doc.SyncStatus == "synced" {
				continue
			}
			w.syncOne(ctx, doc)
		case <-ticker.C:
			w.drainPending(ctx)
		}
	}
}

func (w *SyncWorker) drainPending(ctx context.Context) {
	docs, err := w.store.ListPendingSync(ctx, 50)
	if err != nil {
		log.Printf("minio sync worker list pending error: %v", err)
		return
	}
	for i := range docs {
		if ctx.Err() != nil {
			return
		}
		w.syncOne(ctx, &docs[i])
	}
}

func (w *SyncWorker) syncOne(ctx context.Context, doc *Document) {
	_ = w.store.UpdateSyncStatus(ctx, doc.ID, "syncing", nil, nil)
	if w.notifier != nil {
		w.notifier.BroadcastDocSyncUpdate(doc.VaultID, doc.ID, "syncing", time.Time{})
	}

	uploadCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	localPath := LocalBlobPath(w.storageDir, doc.ObjectKey)
	objName := MinIOObjectName(doc.VaultID, doc.ObjectKey)
	if err := w.objStore.PutFile(uploadCtx, objName, localPath); err != nil {
		errMsg := "remote_sync_unavailable"
		_ = w.store.UpdateSyncStatus(ctx, doc.ID, "failed", &errMsg, nil)
		if w.notifier != nil {
			w.notifier.BroadcastDocSyncUpdate(doc.VaultID, doc.ID, "failed", time.Time{})
		}
		return
	}

	now := time.Now().UTC()
	if err := w.store.UpdateSyncStatus(ctx, doc.ID, "synced", nil, &now); err != nil {
		log.Printf("minio sync worker status update error: %v", err)
		return
	}
	if w.notifier != nil {
		w.notifier.BroadcastDocSyncUpdate(doc.VaultID, doc.ID, "synced", now)
	}
}
