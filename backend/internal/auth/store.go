package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("forbidden")
	ErrTokenReuse = errors.New("refresh token reuse detected")
)

type User struct {
	ID                  uuid.UUID
	OrgID               uuid.UUID
	LoginHash           []byte
	AuthHash            string
	KDFSalt             []byte
	KDFParams           json.RawMessage
	X25519Pub           []byte
	Ed25519Pub          []byte
	WrappedPrivKeys     []byte
	RecoveryWrappedKeys []byte
	EncryptedProfile    []byte
	Role                string
	DisabledAt          *time.Time
}

type OrgMemberPubKey struct {
	UserID           uuid.UUID
	Role             string
	X25519Pub        []byte
	Ed25519Pub       []byte
	EncryptedProfile []byte
}

type VaultMembership struct {
	VaultID          uuid.UUID
	OrgID            uuid.UUID
	Role             string
	EncryptedMeta    []byte
	MetaNonce        []byte
	WrappedDEK       []byte
	WrapEphemeralPub []byte
	WrapNonce        []byte
	WrappedBy        uuid.UUID
	KeyEpoch         int32
}

type RefreshTokenRecord struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	FamilyID  uuid.UUID
	TokenHash []byte
	ExpiresAt time.Time
}

type RegrantInput struct {
	OrgID            uuid.UUID
	VaultID          uuid.UUID
	AdminUserID      uuid.UUID
	TargetUserID     uuid.UUID
	TargetRole       string
	WrappedDEK       []byte
	WrapEphemeralPub []byte
	WrapNonce        []byte
	KeyEpoch         int32
}

// Store defines persistence operations for zero-knowledge auth, recovery, and vault DEK grants.
type Store interface {
	CreateOrgAndAdmin(ctx context.Context, orgName string, u *User) error
	CreateMember(ctx context.Context, u *User) error
	GetUserByLoginHash(ctx context.Context, loginHash []byte) (*User, error)
	GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error)
	ListOrgMemberPubKeys(ctx context.Context, orgID uuid.UUID) ([]OrgMemberPubKey, error)
	ListUserVaults(ctx context.Context, userID uuid.UUID) ([]VaultMembership, error)
	CreateVaultWithAdmin(ctx context.Context, orgID, adminUserID uuid.UUID, encMeta, metaNonce, wrappedDEK, wrapEphPub, wrapNonce []byte) (*VaultMembership, error)
	RegrantVaultDEK(ctx context.Context, in RegrantInput) error
	StoreRefreshToken(ctx context.Context, rec RefreshTokenRecord) error
	RotateRefreshToken(ctx context.Context, oldHash []byte, newRec RefreshTokenRecord) (userID uuid.UUID, familyID uuid.UUID, err error)
	RevokeRefreshFamily(ctx context.Context, tokenHash []byte) error
	SwapRecoveryCredentials(ctx context.Context, userID uuid.UUID, authHash string, kdfSalt []byte, kdfParams json.RawMessage, wrappedPrivKeys, recoveryWrappedKeys []byte) error
}

type PGStore struct {
	pool *pgxpool.Pool
}

func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *PGStore) CreateOrgAndAdmin(ctx context.Context, orgName string, u *User) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.QueryRow(ctx, `
		INSERT INTO organizations (name) VALUES ($1) RETURNING id
	`, orgName).Scan(&u.OrgID); err != nil {
		return fmt.Errorf("insert organization: %w", err)
	}

	if err := tx.QueryRow(ctx, `
		INSERT INTO users (
			org_id, login_hash, auth_hash, kdf_salt, kdf_params,
			x25519_pub, ed25519_pub, wrapped_priv_keys, recovery_wrapped_keys,
			encrypted_profile, role
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id
	`, u.OrgID, u.LoginHash, u.AuthHash, u.KDFSalt, u.KDFParams,
		u.X25519Pub, u.Ed25519Pub, u.WrappedPrivKeys, u.RecoveryWrappedKeys,
		u.EncryptedProfile, u.Role,
	).Scan(&u.ID); err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert admin user: %w", err)
	}

	return tx.Commit(ctx)
}

func (s *PGStore) CreateMember(ctx context.Context, u *User) error {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (
			org_id, login_hash, auth_hash, kdf_salt, kdf_params,
			x25519_pub, ed25519_pub, wrapped_priv_keys, recovery_wrapped_keys,
			encrypted_profile, role
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id
	`, u.OrgID, u.LoginHash, u.AuthHash, u.KDFSalt, u.KDFParams,
		u.X25519Pub, u.Ed25519Pub, u.WrappedPrivKeys, u.RecoveryWrappedKeys,
		u.EncryptedProfile, u.Role,
	).Scan(&u.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return fmt.Errorf("insert member: %w", err)
	}
	return nil
}

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(
		&u.ID, &u.OrgID, &u.LoginHash, &u.AuthHash, &u.KDFSalt, &u.KDFParams,
		&u.X25519Pub, &u.Ed25519Pub, &u.WrappedPrivKeys, &u.RecoveryWrappedKeys,
		&u.EncryptedProfile, &u.Role, &u.DisabledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *PGStore) GetUserByLoginHash(ctx context.Context, loginHash []byte) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		SELECT id, org_id, login_hash, auth_hash, kdf_salt, kdf_params,
		       x25519_pub, ed25519_pub, wrapped_priv_keys, recovery_wrapped_keys,
		       encrypted_profile, role, disabled_at
		FROM users
		WHERE login_hash = $1
	`, loginHash))
}

func (s *PGStore) GetUserByID(ctx context.Context, userID uuid.UUID) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		SELECT id, org_id, login_hash, auth_hash, kdf_salt, kdf_params,
		       x25519_pub, ed25519_pub, wrapped_priv_keys, recovery_wrapped_keys,
		       encrypted_profile, role, disabled_at
		FROM users
		WHERE id = $1
	`, userID))
}

func (s *PGStore) ListOrgMemberPubKeys(ctx context.Context, orgID uuid.UUID) ([]OrgMemberPubKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, role, x25519_pub, ed25519_pub, encrypted_profile
		FROM users
		WHERE org_id = $1 AND disabled_at IS NULL
		ORDER BY created_at ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []OrgMemberPubKey
	for rows.Next() {
		var m OrgMemberPubKey
		if err := rows.Scan(&m.UserID, &m.Role, &m.X25519Pub, &m.Ed25519Pub, &m.EncryptedProfile); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PGStore) ListUserVaults(ctx context.Context, userID uuid.UUID) ([]VaultMembership, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT v.id, v.org_id, vm.role, v.encrypted_meta, v.meta_nonce,
		       vm.wrapped_dek, vm.wrap_ephemeral_pub, vm.wrap_nonce, vm.wrapped_by, vm.key_epoch
		FROM vault_members vm
		JOIN vaults v ON v.id = vm.vault_id
		WHERE vm.user_id = $1 AND v.archived_at IS NULL
		ORDER BY v.created_at ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []VaultMembership
	for rows.Next() {
		var m VaultMembership
		if err := rows.Scan(
			&m.VaultID, &m.OrgID, &m.Role, &m.EncryptedMeta, &m.MetaNonce,
			&m.WrappedDEK, &m.WrapEphemeralPub, &m.WrapNonce, &m.WrappedBy, &m.KeyEpoch,
		); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PGStore) CreateVaultWithAdmin(ctx context.Context, orgID, adminUserID uuid.UUID, encMeta, metaNonce, wrappedDEK, wrapEphPub, wrapNonce []byte) (*VaultMembership, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var vaultID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO vaults (org_id, encrypted_meta, meta_nonce, key_epoch, created_by)
		VALUES ($1, $2, $3, 1, $4)
		RETURNING id
	`, orgID, encMeta, metaNonce, adminUserID).Scan(&vaultID); err != nil {
		return nil, fmt.Errorf("insert vault: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO vault_members (
			vault_id, user_id, role, wrapped_dek, wrap_ephemeral_pub, wrap_nonce, wrapped_by, key_epoch
		)
		VALUES ($1, $2, 'admin', $3, $4, $5, $2, 1)
	`, vaultID, adminUserID, wrappedDEK, wrapEphPub, wrapNonce); err != nil {
		return nil, fmt.Errorf("insert admin vault_member: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &VaultMembership{
		VaultID:          vaultID,
		OrgID:            orgID,
		Role:             "admin",
		EncryptedMeta:    encMeta,
		MetaNonce:        metaNonce,
		WrappedDEK:       wrappedDEK,
		WrapEphemeralPub: wrapEphPub,
		WrapNonce:        wrapNonce,
		WrappedBy:        adminUserID,
		KeyEpoch:         1,
	}, nil
}

func (s *PGStore) RegrantVaultDEK(ctx context.Context, in RegrantInput) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Verify caller is an admin member of this vault within the same org.
	var callerRole string
	err = tx.QueryRow(ctx, `
		SELECT vm.role
		FROM vault_members vm
		JOIN vaults v ON v.id = vm.vault_id
		WHERE vm.vault_id = $1 AND vm.user_id = $2 AND v.org_id = $3 AND v.archived_at IS NULL
	`, in.VaultID, in.AdminUserID, in.OrgID).Scan(&callerRole)
	if errors.Is(err, pgx.ErrNoRows) || callerRole != "admin" {
		return ErrForbidden
	}
	if err != nil {
		return err
	}

	// Verify target user belongs to the same org and is active.
	var targetExists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM users WHERE id = $1 AND org_id = $2 AND disabled_at IS NULL
		)
	`, in.TargetUserID, in.OrgID).Scan(&targetExists); err != nil {
		return err
	}
	if !targetExists {
		return ErrNotFound
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO vault_members (
			vault_id, user_id, role, wrapped_dek, wrap_ephemeral_pub, wrap_nonce, wrapped_by, key_epoch
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (vault_id, user_id) DO UPDATE SET
			role               = EXCLUDED.role,
			wrapped_dek        = EXCLUDED.wrapped_dek,
			wrap_ephemeral_pub = EXCLUDED.wrap_ephemeral_pub,
			wrap_nonce         = EXCLUDED.wrap_nonce,
			wrapped_by         = EXCLUDED.wrapped_by,
			key_epoch          = EXCLUDED.key_epoch
	`, in.VaultID, in.TargetUserID, in.TargetRole, in.WrappedDEK, in.WrapEphemeralPub, in.WrapNonce, in.AdminUserID, in.KeyEpoch)
	if err != nil {
		return fmt.Errorf("upsert vault_member DEK: %w", err)
	}

	return tx.Commit(ctx)
}

func (s *PGStore) StoreRefreshToken(ctx context.Context, rec RefreshTokenRecord) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5)
	`, rec.ID, rec.UserID, rec.FamilyID, rec.TokenHash, rec.ExpiresAt)
	return err
}

func (s *PGStore) RotateRefreshToken(ctx context.Context, oldHash []byte, newRec RefreshTokenRecord) (uuid.UUID, uuid.UUID, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		oldID      uuid.UUID
		userID     uuid.UUID
		familyID   uuid.UUID
		expiresAt  time.Time
		revokedAt  *time.Time
		replacedBy *uuid.UUID
	)
	err = tx.QueryRow(ctx, `
		SELECT id, user_id, family_id, expires_at, revoked_at, replaced_by
		FROM refresh_tokens
		WHERE token_hash = $1
		FOR UPDATE
	`, oldHash).Scan(&oldID, &userID, &familyID, &expiresAt, &revokedAt, &replacedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}

	// Reuse detection: previously rotated/revoked token presented again -> revoke entire family.
	if revokedAt != nil || replacedBy != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_tokens SET revoked_at = now()
			WHERE family_id = $1 AND revoked_at IS NULL
		`, familyID); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		return userID, familyID, ErrTokenReuse
	}

	if time.Now().After(expiresAt) {
		return uuid.Nil, uuid.Nil, ErrNotFound
	}

	newRec.UserID = userID
	newRec.FamilyID = familyID
	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5)
	`, newRec.ID, newRec.UserID, newRec.FamilyID, newRec.TokenHash, newRec.ExpiresAt); err != nil {
		return uuid.Nil, uuid.Nil, err
	}

	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = now(), replaced_by = $2
		WHERE id = $1
	`, oldID, newRec.ID); err != nil {
		return uuid.Nil, uuid.Nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return userID, familyID, nil
}

func (s *PGStore) RevokeRefreshFamily(ctx context.Context, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = now()
		WHERE family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)
		  AND revoked_at IS NULL
	`, tokenHash)
	return err
}

func (s *PGStore) SwapRecoveryCredentials(ctx context.Context, userID uuid.UUID, authHash string, kdfSalt []byte, kdfParams json.RawMessage, wrappedPrivKeys, recoveryWrappedKeys []byte) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if len(recoveryWrappedKeys) > 0 {
		_, err = tx.Exec(ctx, `
			UPDATE users
			SET auth_hash = $2, kdf_salt = $3, kdf_params = $4,
			    wrapped_priv_keys = $5, recovery_wrapped_keys = $6
			WHERE id = $1 AND disabled_at IS NULL
		`, userID, authHash, kdfSalt, kdfParams, wrappedPrivKeys, recoveryWrappedKeys)
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE users
			SET auth_hash = $2, kdf_salt = $3, kdf_params = $4,
			    wrapped_priv_keys = $5
			WHERE id = $1 AND disabled_at IS NULL
		`, userID, authHash, kdfSalt, kdfParams, wrappedPrivKeys)
	}
	if err != nil {
		return err
	}

	// Revoke all active refresh sessions after credential swap.
	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = now()
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
