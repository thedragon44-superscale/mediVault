package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"health-vault/backend/internal/middleware"
)

const (
	maxAuthBodyBytes      = 1 << 20 // 1 MiB
	recoveryChallengeTTL  = 5 * time.Minute
	maxActiveChallenges   = 4096
	defaultKDFParamsJSON  = `{"m_cost":65536,"t_cost":3,"p_cost":2}`
)

type recoveryChallenge struct {
	UserID    uuid.UUID
	Nonce     [32]byte
	ExpiresAt time.Time
}

// Handler exposes zero-knowledge auth, offline recovery, key-bundle, and Admin DEK re-grant endpoints.
type Handler struct {
	store       Store
	tokens      *middleware.TokenManager
	audit       *middleware.AuditLogger
	antiEnumKey []byte

	chMu       sync.Mutex
	challenges map[string]recoveryChallenge
}

func NewHandler(store Store, tokens *middleware.TokenManager, audit *middleware.AuditLogger, antiEnumKey []byte) *Handler {
	keyCopy := make([]byte, len(antiEnumKey))
	copy(keyCopy, antiEnumKey)
	return &Handler{
		store:       store,
		tokens:      tokens,
		audit:       audit,
		antiEnumKey: keyCopy,
		challenges:  make(map[string]recoveryChallenge),
	}
}

func (h *Handler) RegisterRoutes(r chi.Router) {
	// Public auth & offline recovery endpoints (still protected by Cloudflare Access middleware upstream)
	r.Post("/api/auth/kdf-params", h.handleKDFParams)
	r.Post("/api/auth/register", h.handleRegister)
	r.Post("/api/auth/login", h.handleLogin)
	r.Post("/api/auth/refresh", h.handleRefresh)
	r.Post("/api/auth/logout", h.handleLogout)
	r.Post("/api/auth/recovery/challenge", h.handleRecoveryChallenge)
	r.Post("/api/auth/recovery/complete", h.handleRecoveryComplete)

	// Authenticated endpoints
	r.Group(func(pr chi.Router) {
		pr.Use(h.tokens.RequireAuth)
		pr.Get("/api/auth/key-bundle", h.handleKeyBundle)
		pr.Post("/api/org/members", h.handleCreateMember)
		pr.Post("/api/vaults", h.handleCreateVault)
		pr.Get("/api/vaults", h.handleListVaults)
		pr.Post("/api/vaults/{vaultID}/regrant", h.handleRegrantDEK)
	})
}

// RecoverySignatureDigest builds the canonical 32-byte digest signed by Ed25519 during offline recovery.
func RecoverySignatureDigest(challengeNonce []byte, userID uuid.UUID, newAuthKey, newKDFSalt, newWrappedPrivKeys []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("health-vault-recovery-v1|"))
	_, _ = h.Write(challengeNonce)
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(userID.String()))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(newAuthKey)
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(newKDFSalt)
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write(newWrappedPrivKeys)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func b64Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func b64Encode(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (h *Handler) recordAudit(r *http.Request, action string, vaultID *uuid.UUID, status int, meta map[string]any) {
	if h.audit != nil {
		h.audit.Record(r, action, vaultID, status, meta)
	}
}

func (h *Handler) handleKDFParams(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LoginHash string `json:"login_hash"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	loginHash, err := b64Decode(req.LoginHash)
	if err != nil || len(loginHash) != 32 {
		http.Error(w, "login_hash must be 32 bytes base64", http.StatusBadRequest)
		return
	}

	user, err := h.store.GetUserByLoginHash(r.Context(), loginHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Anti-enumeration deterministic pseudo-salt.
			mac := hmac.New(sha256.New, h.antiEnumKey)
			_, _ = mac.Write([]byte("kdf-salt|"))
			_, _ = mac.Write(loginHash)
			fakeSalt := mac.Sum(nil)[:16]
			writeJSON(w, http.StatusOK, map[string]any{
				"kdf_salt":   b64Encode(fakeSalt),
				"kdf_params": json.RawMessage(defaultKDFParamsJSON),
			})
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"kdf_salt":   b64Encode(user.KDFSalt),
		"kdf_params": user.KDFParams,
	})
}

type registerUserPayload struct {
	OrgName             string          `json:"org_name,omitempty"`
	Role                string          `json:"role,omitempty"`
	LoginHash           string          `json:"login_hash"`
	AuthKey             string          `json:"auth_key"`
	KDFSalt             string          `json:"kdf_salt"`
	KDFParams           json.RawMessage `json:"kdf_params"`
	X25519Pub           string          `json:"x25519_pub"`
	Ed25519Pub          string          `json:"ed25519_pub"`
	WrappedPrivKeys     string          `json:"wrapped_priv_keys"`
	RecoveryWrappedKeys string          `json:"recovery_wrapped_keys,omitempty"`
	EncryptedProfile    string          `json:"encrypted_profile,omitempty"`
}

func parseAndValidateUser(req registerUserPayload, role string) (*User, error) {
	loginHash, err := b64Decode(req.LoginHash)
	if err != nil || len(loginHash) != 32 {
		return nil, errors.New("login_hash must be 32 bytes")
	}
	authKey, err := b64Decode(req.AuthKey)
	if err != nil || len(authKey) != 32 {
		return nil, errors.New("auth_key must be 32 bytes")
	}
	kdfSalt, err := b64Decode(req.KDFSalt)
	if err != nil || len(kdfSalt) < 16 || len(kdfSalt) > 64 {
		return nil, errors.New("kdf_salt must be 16..64 bytes")
	}
	if len(req.KDFParams) == 0 || !json.Valid(req.KDFParams) {
		return nil, errors.New("kdf_params must be valid JSON")
	}
	x25519Pub, err := b64Decode(req.X25519Pub)
	if err != nil || len(x25519Pub) != 32 {
		return nil, errors.New("x25519_pub must be 32 bytes")
	}
	ed25519Pub, err := b64Decode(req.Ed25519Pub)
	if err != nil || len(ed25519Pub) != 32 {
		return nil, errors.New("ed25519_pub must be 32 bytes")
	}
	wrappedPriv, err := b64Decode(req.WrappedPrivKeys)
	if err != nil || len(wrappedPriv) == 0 {
		return nil, errors.New("wrapped_priv_keys is required")
	}
	recWrapped, err := b64Decode(req.RecoveryWrappedKeys)
	if err != nil {
		return nil, errors.New("invalid recovery_wrapped_keys")
	}
	encProfile, err := b64Decode(req.EncryptedProfile)
	if err != nil {
		return nil, errors.New("invalid encrypted_profile")
	}

	authHash, err := HashAuthKey(authKey)
	if err != nil {
		return nil, err
	}

	return &User{
		LoginHash:           loginHash,
		AuthHash:            authHash,
		KDFSalt:             kdfSalt,
		KDFParams:           req.KDFParams,
		X25519Pub:           x25519Pub,
		Ed25519Pub:          ed25519Pub,
		WrappedPrivKeys:     wrappedPriv,
		RecoveryWrappedKeys: recWrapped,
		EncryptedProfile:    encProfile,
		Role:                role,
	}, nil
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerUserPayload
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	orgName := strings.TrimSpace(req.OrgName)
	if orgName == "" {
		http.Error(w, "org_name is required", http.StatusBadRequest)
		return
	}

	user, err := parseAndValidateUser(req, "admin")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.store.CreateOrgAndAdmin(r.Context(), orgName, user); err != nil {
		if errors.Is(err, ErrConflict) {
			http.Error(w, "account already exists", http.StatusConflict)
			return
		}
		http.Error(w, "failed to register", http.StatusInternalServerError)
		return
	}

	h.issueSessionResponse(w, r, http.StatusCreated, user)
}

func (h *Handler) handleCreateMember(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok || claims.Role != "admin" {
		http.Error(w, "admin role required", http.StatusForbidden)
		return
	}

	var req registerUserPayload
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "patient"
	}

	user, err := parseAndValidateUser(req, role)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	user.OrgID = claims.OrgID

	if err := h.store.CreateMember(r.Context(), user); err != nil {
		if errors.Is(err, ErrConflict) {
			http.Error(w, "member already exists", http.StatusConflict)
			return
		}
		http.Error(w, "failed to create member", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"user_id":     user.ID.String(),
		"org_id":      user.OrgID.String(),
		"role":        user.Role,
		"x25519_pub":  b64Encode(user.X25519Pub),
		"ed25519_pub": b64Encode(user.Ed25519Pub),
	})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LoginHash string `json:"login_hash"`
		AuthKey   string `json:"auth_key"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	loginHash, err := b64Decode(req.LoginHash)
	if err != nil || len(loginHash) != 32 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	authKey, err := b64Decode(req.AuthKey)
	if err != nil || len(authKey) != 32 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	user, err := h.store.GetUserByLoginHash(r.Context(), loginHash)
	if err != nil || user.DisabledAt != nil {
		h.recordAudit(r, "auth.login_failed", nil, http.StatusUnauthorized, nil)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	matched, err := VerifyAuthKey(authKey, user.AuthHash)
	if err != nil || !matched {
		h.recordAudit(r, "auth.login_failed", nil, http.StatusUnauthorized, nil)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	h.issueSessionResponse(w, r, http.StatusOK, user)
}

func (h *Handler) issueSessionResponse(w http.ResponseWriter, r *http.Request, status int, user *User) {
	accessToken, accessExp, err := h.tokens.IssueAccessToken(user.ID, user.OrgID, user.Role)
	if err != nil {
		http.Error(w, "failed to issue token", http.StatusInternalServerError)
		return
	}
	refreshPlain, refreshHash, err := middleware.GenerateRefreshToken()
	if err != nil {
		http.Error(w, "failed to issue refresh token", http.StatusInternalServerError)
		return
	}

	rec := RefreshTokenRecord{
		ID:        uuid.New(),
		UserID:    user.ID,
		FamilyID:  uuid.New(),
		TokenHash: refreshHash[:],
		ExpiresAt: time.Now().UTC().Add(h.tokens.RefreshTTL()),
	}
	if err := h.store.StoreRefreshToken(r.Context(), rec); err != nil {
		http.Error(w, "failed to persist session", http.StatusInternalServerError)
		return
	}

	writeJSON(w, status, map[string]any{
		"access_token":  accessToken,
		"expires_at":    accessExp.UTC().Format(time.RFC3339),
		"refresh_token": refreshPlain,
		"user": map[string]any{
			"id":                    user.ID.String(),
			"org_id":                user.OrgID.String(),
			"role":                  user.Role,
			"x25519_pub":            b64Encode(user.X25519Pub),
			"ed25519_pub":           b64Encode(user.Ed25519Pub),
			"wrapped_priv_keys":     b64Encode(user.WrappedPrivKeys),
			"recovery_wrapped_keys": b64Encode(user.RecoveryWrappedKeys),
			"encrypted_profile":     b64Encode(user.EncryptedProfile),
		},
	})
}

func (h *Handler) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		http.Error(w, "refresh_token is required", http.StatusBadRequest)
		return
	}

	oldHash := middleware.HashRefreshToken(req.RefreshToken)
	newPlain, newHash, err := middleware.GenerateRefreshToken()
	if err != nil {
		http.Error(w, "failed to rotate token", http.StatusInternalServerError)
		return
	}

	newRec := RefreshTokenRecord{
		ID:        uuid.New(),
		TokenHash: newHash[:],
		ExpiresAt: time.Now().UTC().Add(h.tokens.RefreshTTL()),
	}

	userID, familyID, err := h.store.RotateRefreshToken(r.Context(), oldHash[:], newRec)
	if err != nil {
		if errors.Is(err, ErrTokenReuse) {
			h.recordAudit(r, "auth.refresh_reuse_revoked", nil, http.StatusUnauthorized, map[string]any{
				"family_id": familyID.String(),
			})
			http.Error(w, "session revoked due to token reuse", http.StatusUnauthorized)
			return
		}
		http.Error(w, "invalid or expired refresh token", http.StatusUnauthorized)
		return
	}

	user, err := h.store.GetUserByID(r.Context(), userID)
	if err != nil || user.DisabledAt != nil {
		http.Error(w, "account unavailable", http.StatusUnauthorized)
		return
	}

	accessToken, accessExp, err := h.tokens.IssueAccessToken(user.ID, user.OrgID, user.Role)
	if err != nil {
		http.Error(w, "failed to issue access token", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"expires_at":    accessExp.UTC().Format(time.RFC3339),
		"refresh_token": newPlain,
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		http.Error(w, "refresh_token is required", http.StatusBadRequest)
		return
	}
	hash := middleware.HashRefreshToken(req.RefreshToken)
	_ = h.store.RevokeRefreshFamily(r.Context(), hash[:])
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleKeyBundle(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	user, err := h.store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	vaults, err := h.store.ListUserVaults(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, "failed to load vaults", http.StatusInternalServerError)
		return
	}
	members, err := h.store.ListOrgMemberPubKeys(r.Context(), claims.OrgID)
	if err != nil {
		http.Error(w, "failed to load org members", http.StatusInternalServerError)
		return
	}

	vaultResp := make([]map[string]any, 0, len(vaults))
	for _, v := range vaults {
		vaultResp = append(vaultResp, vaultMembershipJSON(v))
	}
	memberResp := make([]map[string]any, 0, len(members))
	for _, m := range members {
		memberResp = append(memberResp, map[string]any{
			"user_id":           m.UserID.String(),
			"role":              m.Role,
			"x25519_pub":        b64Encode(m.X25519Pub),
			"ed25519_pub":       b64Encode(m.Ed25519Pub),
			"encrypted_profile": b64Encode(m.EncryptedProfile),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":                    user.ID.String(),
			"org_id":                user.OrgID.String(),
			"role":                  user.Role,
			"kdf_salt":              b64Encode(user.KDFSalt),
			"kdf_params":            user.KDFParams,
			"x25519_pub":            b64Encode(user.X25519Pub),
			"ed25519_pub":           b64Encode(user.Ed25519Pub),
			"wrapped_priv_keys":     b64Encode(user.WrappedPrivKeys),
			"recovery_wrapped_keys": b64Encode(user.RecoveryWrappedKeys),
			"encrypted_profile":     b64Encode(user.EncryptedProfile),
		},
		"vaults":      vaultResp,
		"org_members": memberResp,
	})
}

func (h *Handler) handleRecoveryChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LoginHash string `json:"login_hash"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	loginHash, err := b64Decode(req.LoginHash)
	if err != nil || len(loginHash) != 32 {
		http.Error(w, "login_hash must be 32 bytes", http.StatusBadRequest)
		return
	}

	user, err := h.store.GetUserByLoginHash(r.Context(), loginHash)
	if err != nil || user.DisabledAt != nil || len(user.RecoveryWrappedKeys) == 0 {
		http.Error(w, "recovery unavailable", http.StatusNotFound)
		return
	}

	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		http.Error(w, "failed to generate challenge", http.StatusInternalServerError)
		return
	}
	challengeID := uuid.NewString()

	h.chMu.Lock()
	now := time.Now().UTC()
	if len(h.challenges) >= maxActiveChallenges {
		for k, v := range h.challenges {
			if now.After(v.ExpiresAt) {
				delete(h.challenges, k)
			}
		}
	}
	h.challenges[challengeID] = recoveryChallenge{
		UserID:    user.ID,
		Nonce:     nonce,
		ExpiresAt: now.Add(recoveryChallengeTTL),
	}
	h.chMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id":          challengeID,
		"challenge_nonce":       b64Encode(nonce[:]),
		"user_id":               user.ID.String(),
		"x25519_pub":            b64Encode(user.X25519Pub),
		"ed25519_pub":           b64Encode(user.Ed25519Pub),
		"recovery_wrapped_keys": b64Encode(user.RecoveryWrappedKeys),
	})
}

func (h *Handler) handleRecoveryComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeID         string          `json:"challenge_id"`
		NewAuthKey          string          `json:"new_auth_key"`
		NewKDFSalt          string          `json:"new_kdf_salt"`
		NewKDFParams        json.RawMessage `json:"new_kdf_params"`
		NewWrappedPrivKeys  string          `json:"new_wrapped_priv_keys"`
		NewRecoveryWrapped  string          `json:"new_recovery_wrapped_keys,omitempty"`
		Ed25519Signature    string          `json:"ed25519_signature"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	h.chMu.Lock()
	ch, ok := h.challenges[req.ChallengeID]
	if ok {
		delete(h.challenges, req.ChallengeID) // single-use challenge
	}
	h.chMu.Unlock()

	if !ok || time.Now().UTC().After(ch.ExpiresAt) {
		http.Error(w, "invalid or expired challenge", http.StatusUnauthorized)
		return
	}

	newAuthKey, err := b64Decode(req.NewAuthKey)
	if err != nil || len(newAuthKey) != 32 {
		http.Error(w, "new_auth_key must be 32 bytes", http.StatusBadRequest)
		return
	}
	newKDFSalt, err := b64Decode(req.NewKDFSalt)
	if err != nil || len(newKDFSalt) < 16 || len(newKDFSalt) > 64 {
		http.Error(w, "new_kdf_salt must be 16..64 bytes", http.StatusBadRequest)
		return
	}
	if len(req.NewKDFParams) == 0 || !json.Valid(req.NewKDFParams) {
		http.Error(w, "new_kdf_params must be valid JSON", http.StatusBadRequest)
		return
	}
	newWrappedPriv, err := b64Decode(req.NewWrappedPrivKeys)
	if err != nil || len(newWrappedPriv) == 0 {
		http.Error(w, "new_wrapped_priv_keys is required", http.StatusBadRequest)
		return
	}
	newRecWrapped, err := b64Decode(req.NewRecoveryWrapped)
	if err != nil {
		http.Error(w, "invalid new_recovery_wrapped_keys", http.StatusBadRequest)
		return
	}
	sig, err := b64Decode(req.Ed25519Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		http.Error(w, "ed25519_signature must be 64 bytes", http.StatusBadRequest)
		return
	}

	user, err := h.store.GetUserByID(r.Context(), ch.UserID)
	if err != nil || user.DisabledAt != nil {
		http.Error(w, "recovery unavailable", http.StatusUnauthorized)
		return
	}

	digest := RecoverySignatureDigest(ch.Nonce[:], user.ID, newAuthKey, newKDFSalt, newWrappedPriv)
	if !ed25519.Verify(ed25519.PublicKey(user.Ed25519Pub), digest[:], sig) {
		h.recordAudit(r, "auth.recovery_invalid_sig", nil, http.StatusUnauthorized, nil)
		http.Error(w, "invalid recovery signature", http.StatusUnauthorized)
		return
	}

	newAuthHash, err := HashAuthKey(newAuthKey)
	if err != nil {
		http.Error(w, "failed to hash credentials", http.StatusInternalServerError)
		return
	}

	if err := h.store.SwapRecoveryCredentials(
		r.Context(), user.ID, newAuthHash, newKDFSalt, req.NewKDFParams, newWrappedPriv, newRecWrapped,
	); err != nil {
		http.Error(w, "failed to swap credentials", http.StatusInternalServerError)
		return
	}

	h.recordAudit(r, "auth.recovery_completed", nil, http.StatusOK, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok || claims.Role != "admin" {
		http.Error(w, "admin role required", http.StatusForbidden)
		return
	}

	var req struct {
		EncryptedMeta    string `json:"encrypted_meta"`
		MetaNonce        string `json:"meta_nonce"`
		WrappedDEK       string `json:"wrapped_dek"`
		WrapEphemeralPub string `json:"wrap_ephemeral_pub,omitempty"`
		WrapNonce        string `json:"wrap_nonce"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	encMeta, err := b64Decode(req.EncryptedMeta)
	if err != nil || len(encMeta) == 0 {
		http.Error(w, "encrypted_meta is required", http.StatusBadRequest)
		return
	}
	metaNonce, err := b64Decode(req.MetaNonce)
	if err != nil || len(metaNonce) != 24 {
		http.Error(w, "meta_nonce must be 24 bytes", http.StatusBadRequest)
		return
	}
	wrappedDEK, err := b64Decode(req.WrappedDEK)
	if err != nil || len(wrappedDEK) == 0 {
		http.Error(w, "wrapped_dek is required", http.StatusBadRequest)
		return
	}
	wrapEphPub, err := b64Decode(req.WrapEphemeralPub)
	if err != nil || (len(wrapEphPub) != 0 && len(wrapEphPub) != 32) {
		http.Error(w, "wrap_ephemeral_pub must be 32 bytes if provided", http.StatusBadRequest)
		return
	}
	wrapNonce, err := b64Decode(req.WrapNonce)
	if err != nil || len(wrapNonce) != 24 {
		http.Error(w, "wrap_nonce must be 24 bytes", http.StatusBadRequest)
		return
	}

	m, err := h.store.CreateVaultWithAdmin(r.Context(), claims.OrgID, claims.UserID, encMeta, metaNonce, wrappedDEK, wrapEphPub, wrapNonce)
	if err != nil {
		http.Error(w, "failed to create vault", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, vaultMembershipJSON(*m))
}

func (h *Handler) handleListVaults(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	vaults, err := h.store.ListUserVaults(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, "failed to list vaults", http.StatusInternalServerError)
		return
	}
	out := make([]map[string]any, 0, len(vaults))
	for _, v := range vaults {
		out = append(out, vaultMembershipJSON(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"vaults": out})
}

func (h *Handler) handleRegrantDEK(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	vaultID, err := uuid.Parse(chi.URLParam(r, "vaultID"))
	if err != nil {
		http.Error(w, "invalid vaultID", http.StatusBadRequest)
		return
	}

	var req struct {
		TargetUserID     string `json:"target_user_id"`
		TargetRole       string `json:"target_role"`
		WrappedDEK       string `json:"wrapped_dek"`
		WrapEphemeralPub string `json:"wrap_ephemeral_pub,omitempty"`
		WrapNonce        string `json:"wrap_nonce"`
		KeyEpoch         int32  `json:"key_epoch"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	targetUserID, err := uuid.Parse(req.TargetUserID)
	if err != nil {
		http.Error(w, "invalid target_user_id", http.StatusBadRequest)
		return
	}
	targetRole := strings.TrimSpace(req.TargetRole)
	if targetRole == "" {
		targetRole = "patient"
	}
	wrappedDEK, err := b64Decode(req.WrappedDEK)
	if err != nil || len(wrappedDEK) == 0 {
		http.Error(w, "wrapped_dek is required", http.StatusBadRequest)
		return
	}
	wrapEphPub, err := b64Decode(req.WrapEphemeralPub)
	if err != nil || (len(wrapEphPub) != 0 && len(wrapEphPub) != 32) {
		http.Error(w, "wrap_ephemeral_pub must be 32 bytes if provided", http.StatusBadRequest)
		return
	}
	wrapNonce, err := b64Decode(req.WrapNonce)
	if err != nil || len(wrapNonce) != 24 {
		http.Error(w, "wrap_nonce must be 24 bytes", http.StatusBadRequest)
		return
	}
	if req.KeyEpoch < 1 {
		req.KeyEpoch = 1
	}

	err = h.store.RegrantVaultDEK(r.Context(), RegrantInput{
		OrgID:            claims.OrgID,
		VaultID:          vaultID,
		AdminUserID:      claims.UserID,
		TargetUserID:     targetUserID,
		TargetRole:       targetRole,
		WrappedDEK:       wrappedDEK,
		WrapEphemeralPub: wrapEphPub,
		WrapNonce:        wrapNonce,
		KeyEpoch:         req.KeyEpoch,
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			http.Error(w, "vault admin role required", http.StatusForbidden)
			return
		}
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "target user not found in organization", http.StatusNotFound)
			return
		}
		http.Error(w, "failed to re-grant DEK", http.StatusInternalServerError)
		return
	}

	h.recordAudit(r, "vault.dek_regrant", &vaultID, http.StatusNoContent, map[string]any{
		"target_user_id": targetUserID.String(),
		"key_epoch":      req.KeyEpoch,
	})
	w.WriteHeader(http.StatusNoContent)
}

func vaultMembershipJSON(v VaultMembership) map[string]any {
	return map[string]any{
		"vault_id":           v.VaultID.String(),
		"org_id":             v.OrgID.String(),
		"role":               v.Role,
		"encrypted_meta":     b64Encode(v.EncryptedMeta),
		"meta_nonce":         b64Encode(v.MetaNonce),
		"wrapped_dek":        b64Encode(v.WrappedDEK),
		"wrap_ephemeral_pub": b64Encode(v.WrapEphemeralPub),
		"wrap_nonce":         b64Encode(v.WrapNonce),
		"wrapped_by":         v.WrappedBy.String(),
		"key_epoch":          v.KeyEpoch,
	}
}
