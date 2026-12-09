package ws

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"health-vault/backend/internal/wire"
)

var (
	ErrForbidden = errors.New("forbidden")
	ErrNotFound  = errors.New("not found")
)

// BlobData is the Go-native representation of wire.EncryptedBlob.
type BlobData struct {
	Kind        wire.BlobKind
	ItemID      uuid.UUID
	VaultID     uuid.UUID
	SenderID    uuid.UUID
	RecordType  string
	SeqNum      uint64
	SyncSeq     uint64
	KeyEpoch    uint32
	Nonce       []byte
	Ciphertext  []byte
	Signature   []byte
	TimestampMs int64
	Deleted     bool
}

// Store abstracts SQL ACL checks and encrypted blob persistence for the WS hub.
type Store interface {
	IsVaultMember(ctx context.Context, vaultID, userID uuid.UUID) (bool, error)
	ListUserVaultIDs(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error)
	UpsertRecord(ctx context.Context, blob BlobData) (syncSeq uint64, tsMs int64, err error)
	DeleteRecord(ctx context.Context, blob BlobData) (syncSeq uint64, tsMs int64, err error)
	InsertChatMessage(ctx context.Context, blob BlobData) (syncSeq uint64, tsMs int64, err error)
	FetchSyncBatch(ctx context.Context, vaultID uuid.UUID, sinceSyncSeq uint64, limit int) (blobs []BlobData, latestSyncSeq uint64, hasMore bool, err error)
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

func (s *PGStore) ListUserVaultIDs(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT vm.vault_id
		FROM vault_members vm
		JOIN vaults v ON v.id = vm.vault_id
		WHERE vm.user_id = $1 AND v.archived_at IS NULL
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *PGStore) UpsertRecord(ctx context.Context, b BlobData) (uint64, int64, error) {
	var (
		syncSeq   int64
		updatedAt time.Time
	)
	err := s.pool.QueryRow(ctx, `
		INSERT INTO vault_records (
			id, vault_id, record_type, seq_num, ciphertext, nonce, signature, sender_id, key_epoch, deleted_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL)
		ON CONFLICT (id) DO UPDATE SET
			record_type = EXCLUDED.record_type,
			seq_num     = EXCLUDED.seq_num,
			sync_seq    = nextval('vault_sync_seq'),
			ciphertext  = EXCLUDED.ciphertext,
			nonce       = EXCLUDED.nonce,
			signature   = EXCLUDED.signature,
			sender_id   = EXCLUDED.sender_id,
			key_epoch   = EXCLUDED.key_epoch,
			deleted_at  = NULL
		WHERE vault_records.vault_id = EXCLUDED.vault_id
		RETURNING sync_seq, updated_at
	`, b.ItemID, b.VaultID, b.RecordType, int64(b.SeqNum), b.Ciphertext, b.Nonce, b.Signature, b.SenderID, int32(b.KeyEpoch)).
		Scan(&syncSeq, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, ErrForbidden
	}
	if err != nil {
		return 0, 0, fmt.Errorf("upsert vault_record: %w", err)
	}
	return uint64(syncSeq), updatedAt.UTC().UnixMilli(), nil
}

func (s *PGStore) DeleteRecord(ctx context.Context, b BlobData) (uint64, int64, error) {
	var (
		syncSeq   int64
		deletedAt time.Time
	)
	err := s.pool.QueryRow(ctx, `
		UPDATE vault_records
		SET deleted_at = now(),
		    seq_num    = $3,
		    sync_seq   = nextval('vault_sync_seq'),
		    ciphertext = $4,
		    nonce      = $5,
		    signature  = $6,
		    sender_id  = $7,
		    key_epoch  = $8
		WHERE id = $1 AND vault_id = $2
		RETURNING sync_seq, deleted_at
	`, b.ItemID, b.VaultID, int64(b.SeqNum), b.Ciphertext, b.Nonce, b.Signature, b.SenderID, int32(b.KeyEpoch)).
		Scan(&syncSeq, &deletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, ErrNotFound
	}
	if err != nil {
		return 0, 0, fmt.Errorf("delete vault_record: %w", err)
	}
	return uint64(syncSeq), deletedAt.UTC().UnixMilli(), nil
}

func (s *PGStore) InsertChatMessage(ctx context.Context, b BlobData) (uint64, int64, error) {
	var (
		syncSeq   int64
		createdAt time.Time
	)
	err := s.pool.QueryRow(ctx, `
		INSERT INTO chat_messages (
			id, vault_id, sender_id, seq_num, ciphertext, nonce, signature, key_epoch
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING sync_seq, created_at
	`, b.ItemID, b.VaultID, b.SenderID, int64(b.SeqNum), b.Ciphertext, b.Nonce, b.Signature, int32(b.KeyEpoch)).
		Scan(&syncSeq, &createdAt)
	if err != nil {
		return 0, 0, fmt.Errorf("insert chat_message: %w", err)
	}
	return uint64(syncSeq), createdAt.UTC().UnixMilli(), nil
}

func (s *PGStore) FetchSyncBatch(ctx context.Context, vaultID uuid.UUID, sinceSyncSeq uint64, limit int) ([]BlobData, uint64, bool, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	fetchLimit := limit + 1

	rows, err := s.pool.Query(ctx, `
		SELECT kind, id, vault_id, sender_id, record_type, seq_num, sync_seq, key_epoch,
		       nonce, ciphertext, signature, ts, deleted
		FROM (
			SELECT
				CASE WHEN deleted_at IS NOT NULL THEN 2 ELSE 0 END AS kind,
				id, vault_id, sender_id, record_type, seq_num, sync_seq, key_epoch,
				nonce, ciphertext, signature, updated_at AS ts, (deleted_at IS NOT NULL) AS deleted
			FROM vault_records
			WHERE vault_id = $1 AND sync_seq > $2

			UNION ALL

			SELECT
				1 AS kind,
				id, vault_id, sender_id, '' AS record_type, seq_num, sync_seq, key_epoch,
				nonce, ciphertext, signature, created_at AS ts, FALSE AS deleted
			FROM chat_messages
			WHERE vault_id = $1 AND sync_seq > $2
		) merged
		ORDER BY sync_seq ASC
		LIMIT $3
	`, vaultID, int64(sinceSyncSeq), fetchLimit)
	if err != nil {
		return nil, sinceSyncSeq, false, fmt.Errorf("fetch sync batch: %w", err)
	}
	defer rows.Close()

	var out []BlobData
	latest := sinceSyncSeq
	for rows.Next() {
		var (
			kindInt  int
			b        BlobData
			seqNum   int64
			syncSeq  int64
			keyEpoch int32
			ts       time.Time
		)
		if err := rows.Scan(
			&kindInt, &b.ItemID, &b.VaultID, &b.SenderID, &b.RecordType,
			&seqNum, &syncSeq, &keyEpoch, &b.Nonce, &b.Ciphertext, &b.Signature, &ts, &b.Deleted,
		); err != nil {
			return nil, sinceSyncSeq, false, err
		}
		b.Kind = wire.BlobKind(kindInt)
		b.SeqNum = uint64(seqNum)
		b.SyncSeq = uint64(syncSeq)
		b.KeyEpoch = uint32(keyEpoch)
		b.TimestampMs = ts.UTC().UnixMilli()
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, sinceSyncSeq, false, err
	}

	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	if len(out) > 0 {
		latest = out[len(out)-1].SyncSeq
	}
	return out, latest, hasMore, nil
}
