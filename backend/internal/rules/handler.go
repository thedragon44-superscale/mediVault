package rules

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
)

const (
	maxRuleBodyBytes  = 64 << 10 // 64 KiB
	maxPatternLength  = 256
	maxProfileKeyLen  = 128
)

type Handler struct {
	store Store
}

func NewHandler(store Store) *Handler {
	return &Handler{store: store}
}

func (h *Handler) RegisterRoutes(r chi.Router, requireAuth func(http.Handler) http.Handler) {
	r.Group(func(pr chi.Router) {
		pr.Use(requireAuth)
		pr.Get("/api/rules", h.handleList)
		pr.Post("/api/rules", h.handleCreate)
		pr.Put("/api/rules/{ruleID}", h.handleUpdate)
		pr.Delete("/api/rules/{ruleID}", h.handleDelete)
	})
}

type rulePayload struct {
	FieldPattern string `json:"field_pattern"`
	MatchType    string `json:"match_type"`
	ProfileKey   string `json:"profile_key"`
	Priority     *int32 `json:"priority"`
	Enabled      *bool  `json:"enabled"`
}

func validateRulePayload(p rulePayload) (Rule, error) {
	pattern := strings.TrimSpace(p.FieldPattern)
	if pattern == "" || len(pattern) > maxPatternLength {
		return Rule{}, errors.New("field_pattern must be 1..256 chars")
	}
	matchType := strings.TrimSpace(p.MatchType)
	switch matchType {
	case "exact", "contains":
	case "regex":
		if _, err := regexp.Compile(pattern); err != nil {
			return Rule{}, errors.New("invalid regex in field_pattern")
		}
	default:
		return Rule{}, errors.New("match_type must be exact, contains, or regex")
	}

	profileKey := strings.TrimSpace(p.ProfileKey)
	if profileKey == "" || len(profileKey) > maxProfileKeyLen {
		return Rule{}, errors.New("profile_key must be 1..128 chars")
	}

	priority := int32(100)
	if p.Priority != nil {
		priority = *p.Priority
	}
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}

	return Rule{
		FieldPattern: pattern,
		MatchType:    matchType,
		ProfileKey:   profileKey,
		Priority:     priority,
		Enabled:      enabled,
	}, nil
}

func decodeRuleJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRuleBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	list, err := h.store.ListRules(r.Context(), claims.OrgID)
	if err != nil {
		http.Error(w, "failed to load rules", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, rule := range list {
		out = append(out, ruleJSON(rule))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"rules": out})
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok || claims.Role != "admin" {
		http.Error(w, "admin role required", http.StatusForbidden)
		return
	}
	var payload rulePayload
	if err := decodeRuleJSON(w, r, &payload); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	rule, err := validateRulePayload(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rule.OrgID = claims.OrgID
	uid := claims.UserID
	rule.CreatedBy = &uid

	if err := h.store.CreateRule(r.Context(), &rule); err != nil {
		http.Error(w, "failed to create rule", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(ruleJSON(rule))
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok || claims.Role != "admin" {
		http.Error(w, "admin role required", http.StatusForbidden)
		return
	}
	ruleID, err := uuid.Parse(chi.URLParam(r, "ruleID"))
	if err != nil {
		http.Error(w, "invalid ruleID", http.StatusBadRequest)
		return
	}
	var payload rulePayload
	if err := decodeRuleJSON(w, r, &payload); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	rule, err := validateRulePayload(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rule.ID = ruleID
	rule.OrgID = claims.OrgID

	if err := h.store.UpdateRule(r.Context(), &rule); err != nil {
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "rule not found", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to update rule", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ruleJSON(rule))
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok || claims.Role != "admin" {
		http.Error(w, "admin role required", http.StatusForbidden)
		return
	}
	ruleID, err := uuid.Parse(chi.URLParam(r, "ruleID"))
	if err != nil {
		http.Error(w, "invalid ruleID", http.StatusBadRequest)
		return
	}
	if err := h.store.DeleteRule(r.Context(), claims.OrgID, ruleID); err != nil {
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "rule not found", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to delete rule", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func ruleJSON(r Rule) map[string]any {
	return map[string]any{
		"id":            r.ID.String(),
		"org_id":        r.OrgID.String(),
		"field_pattern": r.FieldPattern,
		"match_type":    r.MatchType,
		"profile_key":   r.ProfileKey,
		"priority":      r.Priority,
		"enabled":       r.Enabled,
		"created_at":    r.CreatedAt.UTC().Format(time.RFC3339),
		"updated_at":    r.UpdatedAt.UTC().Format(time.RFC3339),
	}
}
