package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
)

type memRulesStore struct {
	items map[uuid.UUID]Rule
}

func newMemRulesStore() *memRulesStore {
	return &memRulesStore{items: make(map[uuid.UUID]Rule)}
}

func (m *memRulesStore) ListRules(_ context.Context, orgID uuid.UUID) ([]Rule, error) {
	var out []Rule
	for _, r := range m.items {
		if r.OrgID == orgID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memRulesStore) CreateRule(_ context.Context, r *Rule) error {
	r.ID = uuid.New()
	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	m.items[r.ID] = *r
	return nil
}

func (m *memRulesStore) UpdateRule(_ context.Context, r *Rule) error {
	existing, ok := m.items[r.ID]
	if !ok || existing.OrgID != r.OrgID {
		return ErrNotFound
	}
	r.CreatedAt = existing.CreatedAt
	r.UpdatedAt = time.Now().UTC()
	m.items[r.ID] = *r
	return nil
}

func (m *memRulesStore) DeleteRule(_ context.Context, orgID, ruleID uuid.UUID) error {
	existing, ok := m.items[ruleID]
	if !ok || existing.OrgID != orgID {
		return ErrNotFound
	}
	delete(m.items, ruleID)
	return nil
}

func TestRulesCRUDAndACLs(t *testing.T) {
	store := newMemRulesStore()
	tm := middleware.NewTokenManager([]byte(strings.Repeat("r", 32)), 15*time.Minute, 24*time.Hour)
	h := NewHandler(store)
	r := chi.NewRouter()
	h.RegisterRoutes(r, tm.RequireAuth)

	orgA := uuid.New()
	orgB := uuid.New()
	adminTok, _, _ := tm.IssueAccessToken(uuid.New(), orgA, "admin")
	patientTok, _, _ := tm.IssueAccessToken(uuid.New(), orgA, "patient")
	otherOrgAdminTok, _, _ := tm.IssueAccessToken(uuid.New(), orgB, "admin")

	// 1. Non-admin cannot create rules
	body := []byte(`{"field_pattern":"patient_dob","match_type":"contains","profile_key":"patient.dob"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+patientTok)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin create, got %d", rec.Code)
	}

	// 2. Invalid regex rejected
	badRegex := []byte(`{"field_pattern":"[unclosed","match_type":"regex","profile_key":"patient.dob"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(badRegex))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid regex, got %d", rec.Code)
	}

	// 3. Admin creates valid rule
	req = httptest.NewRequest(http.MethodPost, "/api/rules", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// 4. Org member (patient) can list rules
	req = httptest.NewRequest(http.MethodGet, "/api/rules", nil)
	req.Header.Set("Authorization", "Bearer "+patientTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), created.ID) {
		t.Fatalf("expected 200 list containing created rule, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Cross-org admin cannot delete Org A's rule
	req = httptest.NewRequest(http.MethodDelete, "/api/rules/"+created.ID, nil)
	req.Header.Set("Authorization", "Bearer "+otherOrgAdminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-org delete, got %d", rec.Code)
	}

	// 6. Org A admin deletes rule
	req = httptest.NewRequest(http.MethodDelete, "/api/rules/"+created.ID, nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 delete, got %d", rec.Code)
	}
}
