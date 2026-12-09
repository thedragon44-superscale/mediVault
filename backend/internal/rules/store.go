package rules

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrNotFound = errors.New("not found")

// Rule represents an org-editable, non-sensitive PDF AcroForm autofill matcher.
type Rule struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	FieldPattern string
	MatchType    string
	ProfileKey   string
	Priority     int32
	Enabled      bool
	CreatedBy    *uuid.UUID
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type Store interface {
	ListRules(ctx context.Context, orgID uuid.UUID) ([]Rule, error)
	CreateRule(ctx context.Context, r *Rule) error
	UpdateRule(ctx context.Context, r *Rule) error
	DeleteRule(ctx context.Context, orgID, ruleID uuid.UUID) error
}

type PGStore struct {
	pool *pgxpool.Pool
}

func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) ListRules(ctx context.Context, orgID uuid.UUID) ([]Rule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, field_pattern, match_type, profile_key, priority, enabled, created_by, created_at, updated_at
		FROM pdf_mapping_rules
		WHERE org_id = $1
		ORDER BY priority ASC, created_at ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Rule
	for rows.Next() {
		var r Rule
		if err := rows.Scan(
			&r.ID, &r.OrgID, &r.FieldPattern, &r.MatchType, &r.ProfileKey,
			&r.Priority, &r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) CreateRule(ctx context.Context, r *Rule) error {
	return s.pool.QueryRow(ctx, `
		INSERT INTO pdf_mapping_rules (org_id, field_pattern, match_type, profile_key, priority, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at, updated_at
	`, r.OrgID, r.FieldPattern, r.MatchType, r.ProfileKey, r.Priority, r.Enabled, r.CreatedBy).
		Scan(&r.ID, &r.CreatedAt, &r.UpdatedAt)
}

func (s *PGStore) UpdateRule(ctx context.Context, r *Rule) error {
	err := s.pool.QueryRow(ctx, `
		UPDATE pdf_mapping_rules
		SET field_pattern = $3, match_type = $4, profile_key = $5, priority = $6, enabled = $7
		WHERE id = $1 AND org_id = $2
		RETURNING created_at, updated_at
	`, r.ID, r.OrgID, r.FieldPattern, r.MatchType, r.ProfileKey, r.Priority, r.Enabled).
		Scan(&r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *PGStore) DeleteRule(ctx context.Context, orgID, ruleID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM pdf_mapping_rules
		WHERE id = $1 AND org_id = $2
	`, ruleID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
