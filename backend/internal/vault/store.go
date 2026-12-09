package vault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("forbidden")
)

// Document represents a zero-knowledge encrypted file row (UUID object_key only).
type Document struct {
	ID               uuid.UUID
	VaultID          uuid.UUID
	ObjectKey        uuid.UUID
	EncryptedMeta    []byte
	MetaNonce        []byte
	Signature        []byte
	SenderID         uuid.UUID
	KeyEpoch         int32
	ByteSize         int64
	SHA256Ciphertext []byte
	SyncStatus       string
	SyncError        *string
	SyncedAt         *time.Time
	CreatedAt        time.Time
}

// Store defines PostgreSQL operations for encrypted document metadata and ACL enforcement.
type Store interface {
	IsVaultMember(ctx context.Context, vaultID, userID uuid.UUID) (bool, error)
	InsertDocument(ctx context.Context, doc *Document) error
	GetDocument(ctx context.Context, vaultID, docID uuid.UUID) (*Document, error)
	GetDocumentByID(ctx context.Context, docID uuid.UUID) (*Document, error)
	ListDocuments(ctx context.Context, vaultID uuid.UUID) ([]Document, error)
	SoftDeleteDocument(ctx context.Context, vaultID, docID uuid.UUID) (*Document, error)
	ListPendingSync(ctx context.Context, limit int) ([]Document, error)
	UpdateSyncStatus(ctx context.Context, docID uuid.UUID, status string, syncErr *string, syncedAt *time.Time) error
}

type PGStore struct {
	pool *pgxpool.Pool
}

func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) IsVaultMember(ctx context.Context, vaultID, userID uuid.UUID) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM vault_members vm
			JOIN vaults v ON v.id = vm.vault_id
			WHERE vm.vault_id = $1 AND vm.user_id = $2 AND v.archived_at IS NULL
		)
	`, vaultID, userID).Scan(&exists)
	return exists, err
}

func (s *PGStore) InsertDocument(ctx context.Context, d *Document) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO documents (
			id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
			sender_id, key_epoch, byte_size, sha256_ciphertext, sync_status
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending')
		RETURNING created_at
	`, d.ID, d.VaultID, d.ObjectKey, d.EncryptedMeta, d.MetaNonce, d.Signature,
		d.SenderID, d.KeyEpoch, d.ByteSize, d.SHA256Ciphertext,
	).Scan(&d.CreatedAt)
}

func scanDocument(row pgx.Row) (*Document, error) {
	var d Document
	err := row.Scan(
		&d.ID, &d.VaultID, &d.ObjectKey, &d.EncryptedMeta, &d.MetaNonce, &d.Signature,
		&d.SenderID, &d.KeyEpoch, &d.ByteSize, &d.SHA256Ciphertext,
		&d.SyncStatus, &d.SyncError, &d.SyncedAt, &d.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *PGStore) GetDocument(ctx context.Context, vaultID, docID uuid.UUID) (*Document, error) {
	return scanDocument(s.pool.QueryRow(ctx, `
		SELECT id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
		       sender_id, key_epoch, byte_size, sha256_ciphertext,
		       sync_status, sync_error, synced_at, created_at
		FROM documents
		WHERE id = $1 AND vault_id = $2 AND deleted_at IS NULL
	`, docID, vaultID))
}

func (s *PGStore) GetDocumentByID(ctx context.Context, docID uuid.UUID) (*Document, error) {
	return scanDocument(s.pool.QueryRow(ctx, `
		SELECT id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
		       sender_id, key_epoch, byte_size, sha256_ciphertext,
		       sync_status, sync_error, synced_at, created_at
		FROM documents
		WHERE id = $1 AND deleted_at IS NULL
	`, docID))
}

func (s *PGStore) ListDocuments(ctx context.Context, vaultID uuid.UUID) ([]Document, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
		       sender_id, key_epoch, byte_size, sha256_ciphertext,
		       sync_status, sync_error, synced_at, created_at
		FROM documents
		WHERE vault_id = $1 AND deleted_at IS NULL
		ORDER BY created_at DESC
	`, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Document
	for rows.Next() {
		var d Document
		if err := rows.Scan(
			&d.ID, &d.VaultID, &d.ObjectKey, &d.EncryptedMeta, &d.MetaNonce, &d.Signature,
			&d.SenderID, &d.KeyEpoch, &d.ByteSize, &d.SHA256Ciphertext,
			&d.SyncStatus, &d.SyncError, &d.SyncedAt, &d.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *PGStore) SoftDeleteDocument(ctx context.Context, vaultID, docID uuid.UUID) (*Document, error) {
	return scanDocument(s.pool.QueryRow(ctx, `
		UPDATE documents
		SET deleted_at = now()
		WHERE id = $1 AND vault_id = $2 AND deleted_at IS NULL
		RETURNING id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
		          sender_id, key_epoch, byte_size, sha256_ciphertext,
		          sync_status, sync_error, synced_at, created_at
	`, docID, vaultID))
}

func (s *PGStore) ListPendingSync(ctx context.Context, limit int) ([]Document, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, vault_id, object_key, encrypted_meta, meta_nonce, signature,
		       sender_id, key_epoch, byte_size, sha256_ciphertext,
		       sync_status, sync_error, synced_at, created_at
		FROM documents
		WHERE sync_status IN ('pending', 'failed') AND deleted_at IS NULL
		ORDER BY created_at ASC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending sync: %w", err)
	}
	defer rows.Close()

	var out []Document
	for rows.Next() {
		var d Document
		if err := rows.Scan(
			&d.ID, &d.VaultID, &d.ObjectKey, &d.EncryptedMeta, &d.MetaNonce, &d.Signature,
			&d.SenderID, &d.KeyEpoch, &d.ByteSize, &d.SHA256Ciphertext,
			&d.SyncStatus, &d.SyncError, &d.SyncedAt, &d.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *PGStore) UpdateSyncStatus(ctx context.Context, docID uuid.UUID, status string, syncErr *string, syncedAt *time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE documents
		SET sync_status = $2, sync_error = $3, synced_at = $4
		WHERE id = $1
	`, docID, status, syncErr, syncedAt)
	return err
}
