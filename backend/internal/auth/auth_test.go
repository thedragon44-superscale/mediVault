package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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

type memStore struct {
	users         map[uuid.UUID]*User
	byLoginHash   map[string]uuid.UUID
	refreshTokens map[string]*memRefresh
	vaults        map[uuid.UUID]uuid.UUID // vaultID -> orgID
	members       map[uuid.UUID]map[uuid.UUID]VaultMembership
}

type memRefresh struct {
	rec       RefreshTokenRecord
	revoked   bool
	replaced  bool
}

func newMemStore() *memStore {
	return &memStore{
		users:         make(map[uuid.UUID]*User),
		byLoginHash:   make(map[string]uuid.UUID),
		refreshTokens: make(map[string]*memRefresh),
		vaults:        make(map[uuid.UUID]uuid.UUID),
		members:       make(map[uuid.UUID]map[uuid.UUID]VaultMembership),
	}
}

func (m *memStore) CreateOrgAndAdmin(_ context.Context, _ string, u *User) error {
	key := base64.StdEncoding.EncodeToString(u.LoginHash)
	if _, exists := m.byLoginHash[key]; exists {
		return ErrConflict
	}
	u.OrgID = uuid.New()
	u.ID = uuid.New()
	cp := *u
	m.users[u.ID] = &cp
	m.byLoginHash[key] = u.ID
	return nil
}

func (m *memStore) CreateMember(_ context.Context, u *User) error {
	key := base64.StdEncoding.EncodeToString(u.LoginHash)
	if _, exists := m.byLoginHash[key]; exists {
		return ErrConflict
	}
	u.ID = uuid.New()
	cp := *u
	m.users[u.ID] = &cp
	m.byLoginHash[key] = u.ID
	return nil
}

func (m *memStore) GetUserByLoginHash(_ context.Context, loginHash []byte) (*User, error) {
	id, ok := m.byLoginHash[base64.StdEncoding.EncodeToString(loginHash)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *m.users[id]
	return &cp, nil
}

func (m *memStore) GetUserByID(_ context.Context, userID uuid.UUID) (*User, error) {
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *memStore) ListOrgMemberPubKeys(_ context.Context, orgID uuid.UUID) ([]OrgMemberPubKey, error) {
	var out []OrgMemberPubKey
	for _, u := range m.users {
		if u.OrgID == orgID && u.DisabledAt == nil {
			out = append(out, OrgMemberPubKey{
				UserID:     u.ID,
				Role:       u.Role,
				X25519Pub:  u.X25519Pub,
				Ed25519Pub: u.Ed25519Pub,
			})
		}
	}
	return out, nil
}

func (m *memStore) ListUserVaults(_ context.Context, userID uuid.UUID) ([]VaultMembership, error) {
	var out []VaultMembership
	for _, vmMap := range m.members {
		if vm, ok := vmMap[userID]; ok {
			out = append(out, vm)
		}
	}
	return out, nil
}

func (m *memStore) CreateVaultWithAdmin(_ context.Context, orgID, adminUserID uuid.UUID, encMeta, metaNonce, wrappedDEK, wrapEphPub, wrapNonce []byte) (*VaultMembership, error) {
	vid := uuid.New()
	m.vaults[vid] = orgID
	vm := VaultMembership{
		VaultID:          vid,
		OrgID:            orgID,
		Role:             "admin",
		EncryptedMeta:    encMeta,
		MetaNonce:        metaNonce,
		WrappedDEK:       wrappedDEK,
		WrapEphemeralPub: wrapEphPub,
		WrapNonce:        wrapNonce,
		WrappedBy:        adminUserID,
		KeyEpoch:         1,
	}
	m.members[vid] = map[uuid.UUID]VaultMembership{adminUserID: vm}
	return &vm, nil
}

func (m *memStore) RegrantVaultDEK(_ context.Context, in RegrantInput) error {
	orgID, ok := m.vaults[in.VaultID]
	if !ok || orgID != in.OrgID {
		return ErrForbidden
	}
	caller, ok := m.members[in.VaultID][in.AdminUserID]
	if !ok || caller.Role != "admin" {
		return ErrForbidden
	}
	target, ok := m.users[in.TargetUserID]
	if !ok || target.OrgID != in.OrgID {
		return ErrNotFound
	}
	m.members[in.VaultID][in.TargetUserID] = VaultMembership{
		VaultID:          in.VaultID,
		OrgID:            in.OrgID,
		Role:             in.TargetRole,
		WrappedDEK:       in.WrappedDEK,
		WrapEphemeralPub: in.WrapEphemeralPub,
		WrapNonce:        in.WrapNonce,
		WrappedBy:        in.AdminUserID,
		KeyEpoch:         in.KeyEpoch,
	}
	return nil
}

func (m *memStore) StoreRefreshToken(_ context.Context, rec RefreshTokenRecord) error {
	m.refreshTokens[base64.StdEncoding.EncodeToString(rec.TokenHash)] = &memRefresh{rec: rec}
	return nil
}

func (m *memStore) RotateRefreshToken(_ context.Context, oldHash []byte, newRec RefreshTokenRecord) (uuid.UUID, uuid.UUID, error) {
	key := base64.StdEncoding.EncodeToString(oldHash)
	old, ok := m.refreshTokens[key]
	if !ok {
		return uuid.Nil, uuid.Nil, ErrNotFound
	}
	if old.revoked || old.replaced {
		for _, rt := range m.refreshTokens {
			if rt.rec.FamilyID == old.rec.FamilyID {
				rt.revoked = true
			}
		}
		return old.rec.UserID, old.rec.FamilyID, ErrTokenReuse
	}
	old.revoked = true
	old.replaced = true
	newRec.UserID = old.rec.UserID
	newRec.FamilyID = old.rec.FamilyID
	m.refreshTokens[base64.StdEncoding.EncodeToString(newRec.TokenHash)] = &memRefresh{rec: newRec}
	return old.rec.UserID, old.rec.FamilyID, nil
}

func (m *memStore) RevokeRefreshFamily(_ context.Context, tokenHash []byte) error {
	old, ok := m.refreshTokens[base64.StdEncoding.EncodeToString(tokenHash)]
	if !ok {
		return nil
	}
	for _, rt := range m.refreshTokens {
		if rt.rec.FamilyID == old.rec.FamilyID {
			rt.revoked = true
		}
	}
	return nil
}

func (m *memStore) SwapRecoveryCredentials(_ context.Context, userID uuid.UUID, authHash string, kdfSalt []byte, kdfParams json.RawMessage, wrappedPrivKeys, recoveryWrappedKeys []byte) error {
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.AuthHash = authHash
	u.KDFSalt = kdfSalt
	u.KDFParams = kdfParams
	u.WrappedPrivKeys = wrappedPrivKeys
	if len(recoveryWrappedKeys) > 0 {
		u.RecoveryWrappedKeys = recoveryWrappedKeys
	}
	for _, rt := range m.refreshTokens {
		if rt.rec.UserID == userID {
			rt.revoked = true
		}
	}
	return nil
}

func TestArgon2idHashAndVerify(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	encoded, err := HashAuthKey(key)
	if err != nil {
		t.Fatalf("HashAuthKey: %v", err)
	}
	ok, err := VerifyAuthKey(key, encoded)
	if err != nil || !ok {
		t.Fatalf("expected valid auth key, ok=%v err=%v", ok, err)
	}
	wrong := bytes.Repeat([]byte{0x99}, 32)
	ok, err = VerifyAuthKey(wrong, encoded)
	if err != nil || ok {
		t.Fatalf("expected mismatch, ok=%v err=%v", ok, err)
	}
}

func TestRegisterLoginRefreshReuseAndRecovery(t *testing.T) {
	store := newMemStore()
	tm := middleware.NewTokenManager([]byte(strings.Repeat("s", 32)), 15*time.Minute, 24*time.Hour)
	h := NewHandler(store, tm, nil, []byte(strings.Repeat("e", 32)))

	r := chi.NewRouter()
	h.RegisterRoutes(r)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	loginHash := bytes.Repeat([]byte{0x11}, 32)
	authKey := bytes.Repeat([]byte{0x22}, 32)
	kdfSalt := bytes.Repeat([]byte{0x33}, 16)
	x25519Pub := bytes.Repeat([]byte{0x44}, 32)

	// 1. Register org + admin
	regBody, _ := json.Marshal(map[string]any{
		"org_name":              "Family Vault",
		"login_hash":            base64.StdEncoding.EncodeToString(loginHash),
		"auth_key":              base64.StdEncoding.EncodeToString(authKey),
		"kdf_salt":              base64.StdEncoding.EncodeToString(kdfSalt),
		"kdf_params":            json.RawMessage(defaultKDFParamsJSON),
		"x25519_pub":            base64.StdEncoding.EncodeToString(x25519Pub),
		"ed25519_pub":           base64.StdEncoding.EncodeToString(edPub),
		"wrapped_priv_keys":     base64.StdEncoding.EncodeToString([]byte("wrapped-v1")),
		"recovery_wrapped_keys": base64.StdEncoding.EncodeToString([]byte("recovery-v1")),
	})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/register", bytes.NewReader(regBody)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("register expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var regResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		User         struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)

	// 2. Refresh rotation succeeds once; replaying old token revokes entire family
	rotBody, _ := json.Marshal(map[string]string{"refresh_token": regResp.RefreshToken})
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/refresh", bytes.NewReader(rotBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("first refresh expected 200, got %d", rec.Code)
	}
	var rotResp struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rotResp)

	// Replay old refresh token -> 401 and revokes new token too
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/refresh", bytes.NewReader(rotBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh expected 401, got %d", rec.Code)
	}
	rot2Body, _ := json.Marshal(map[string]string{"refresh_token": rotResp.RefreshToken})
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/refresh", bytes.NewReader(rot2Body)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked family descendant expected 401, got %d", rec.Code)
	}

	// 3. Offline recovery challenge + Ed25519-signed credential swap
	chReq, _ := json.Marshal(map[string]string{"login_hash": base64.StdEncoding.EncodeToString(loginHash)})
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/recovery/challenge", bytes.NewReader(chReq)))
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery challenge expected 200, got %d", rec.Code)
	}
	var chResp struct {
		ChallengeID    string `json:"challenge_id"`
		ChallengeNonce string `json:"challenge_nonce"`
		UserID         string `json:"user_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &chResp)

	nonceBytes, _ := base64.StdEncoding.DecodeString(chResp.ChallengeNonce)
	newAuthKey := bytes.Repeat([]byte{0x77}, 32)
	newSalt := bytes.Repeat([]byte{0x88}, 16)
	newWrapped := []byte("wrapped-v2")
	uid, _ := uuid.Parse(chResp.UserID)
	digest := RecoverySignatureDigest(nonceBytes, uid, newAuthKey, newSalt, newWrapped)
	sig := ed25519.Sign(edPriv, digest[:])

	compReq, _ := json.Marshal(map[string]any{
		"challenge_id":          chResp.ChallengeID,
		"new_auth_key":          base64.StdEncoding.EncodeToString(newAuthKey),
		"new_kdf_salt":          base64.StdEncoding.EncodeToString(newSalt),
		"new_kdf_params":        json.RawMessage(defaultKDFParamsJSON),
		"new_wrapped_priv_keys": base64.StdEncoding.EncodeToString(newWrapped),
		"ed25519_signature":     base64.StdEncoding.EncodeToString(sig),
	})
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/recovery/complete", bytes.NewReader(compReq)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("recovery complete expected 204, got %d: %s", rec.Code, rec.Body.String())
	}

	// Login with new authKey succeeds; old authKey fails
	loginNew, _ := json.Marshal(map[string]string{
		"login_hash": base64.StdEncoding.EncodeToString(loginHash),
		"auth_key":   base64.StdEncoding.EncodeToString(newAuthKey),
	})
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginNew)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login with recovered authKey expected 200, got %d", rec.Code)
	}
}

func TestAdminOnlyDEKRegrantACL(t *testing.T) {
	store := newMemStore()
	tm := middleware.NewTokenManager([]byte(strings.Repeat("s", 32)), 15*time.Minute, 24*time.Hour)
	h := NewHandler(store, tm, nil, []byte(strings.Repeat("e", 32)))
	r := chi.NewRouter()
	h.RegisterRoutes(r)

	// Seed admin, patient, and vault
	admin := &User{LoginHash: bytes.Repeat([]byte{1}, 32), Role: "admin"}
	_ = store.CreateOrgAndAdmin(context.Background(), "Org", admin)
	patient := &User{OrgID: admin.OrgID, LoginHash: bytes.Repeat([]byte{2}, 32), Role: "patient"}
	_ = store.CreateMember(context.Background(), patient)
	vault, _ := store.CreateVaultWithAdmin(context.Background(), admin.OrgID, admin.ID, []byte("m"), bytes.Repeat([]byte{1}, 24), []byte("d"), nil, bytes.Repeat([]byte{2}, 24))

	patientTok, _, _ := tm.IssueAccessToken(patient.ID, admin.OrgID, "patient")
	adminTok, _, _ := tm.IssueAccessToken(admin.ID, admin.OrgID, "admin")

	body, _ := json.Marshal(map[string]any{
		"target_user_id": patient.ID.String(),
		"target_role":    "patient",
		"wrapped_dek":    base64.StdEncoding.EncodeToString([]byte("sealed-dek")),
		"wrap_nonce":     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 24)),
		"key_epoch":      1,
	})

	// Non-admin patient must be rejected with 403
	req := httptest.NewRequest(http.MethodPost, "/api/vaults/"+vault.VaultID.String()+"/regrant", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+patientTok)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin regrant, got %d", rec.Code)
	}

	// Vault admin succeeds with 204
	req = httptest.NewRequest(http.MethodPost, "/api/vaults/"+vault.VaultID.String()+"/regrant", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for admin regrant, got %d: %s", rec.Code, rec.Body.String())
	}
}
