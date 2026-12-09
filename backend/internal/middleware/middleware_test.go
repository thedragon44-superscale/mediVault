package middleware

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestCFAccessVerifierRSAJWKS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	const kid = "test-kid-1"
	const aud = "health-vault-aud"

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		resp := jwksResponse{
			Keys: []jwkKey{{
				Kid: kid,
				Kty: "RSA",
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer jwksSrv.Close()

	verifier := NewCFAccessVerifier(false, jwksSrv.URL, aud)
	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	sign := func(claims jwt.RegisteredClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatalf("sign cf jwt: %v", err)
		}
		return s
	}

	now := time.Now()
	validToken := sign(jwt.RegisteredClaims{
		Issuer:    jwksSrv.URL,
		Audience:  jwt.ClaimStrings{aud},
		ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(now),
	})

	// Valid assertion passes
	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set(cfAccessHeader, validToken)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid CF token, got %d", rec.Code)
	}

	// Missing header fails
	req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing CF token, got %d", rec.Code)
	}

	// Wrong audience fails
	badAud := sign(jwt.RegisteredClaims{
		Issuer:    jwksSrv.URL,
		Audience:  jwt.ClaimStrings{"wrong-aud"},
		ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	})
	req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set(cfAccessHeader, badAud)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong aud, got %d", rec.Code)
	}

	// Expired token fails
	expired := sign(jwt.RegisteredClaims{
		Issuer:    jwksSrv.URL,
		Audience:  jwt.ClaimStrings{aud},
		ExpiresAt: jwt.NewNumericDate(now.Add(-2 * time.Minute)),
	})
	req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set(cfAccessHeader, expired)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired CF token, got %d", rec.Code)
	}

	// HS256 algorithm confusion rejected
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    jwksSrv.URL,
		Audience:  jwt.ClaimStrings{aud},
		ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	})
	hsTok.Header["kid"] = kid
	hsStr, _ := hsTok.SignedString([]byte("attacker-key"))
	req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set(cfAccessHeader, hsStr)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for HS256 alg confusion, got %d", rec.Code)
	}
}

func TestTokenManagerAndRequireAuth(t *testing.T) {
	tm := NewTokenManager([]byte(strings.Repeat("k", 32)), 15*time.Minute, 24*time.Hour)
	userID := uuid.New()
	orgID := uuid.New()

	token, exp, err := tm.IssueAccessToken(userID, orgID, "admin")
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	if time.Until(exp) <= 14*time.Minute {
		t.Fatalf("unexpected expiry: %v", exp)
	}

	var gotClaims *Claims
	handler := tm.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Fatal("missing claims in context")
		}
		gotClaims = c
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if gotClaims.UserID != userID || gotClaims.OrgID != orgID || gotClaims.Role != "admin" {
		t.Fatalf("unexpected claims: %+v", gotClaims)
	}

	// Refresh token hash consistency
	rt, h1, err := GenerateRefreshToken()
	if err != nil || len(rt) < 32 {
		t.Fatalf("generate refresh token failed: %v", err)
	}
	if h2 := HashRefreshToken(rt); h1 != h2 {
		t.Fatal("refresh token hash mismatch")
	}
}

func TestStrictCORS(t *testing.T) {
	h := StrictCORS([]string{"tauri://localhost"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed origin preflight
	req := httptest.NewRequest(http.MethodOptions, "/api/auth/login", nil)
	req.Header.Set("Origin", "tauri://localhost")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for allowed preflight, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "tauri://localhost" {
		t.Fatalf("unexpected ACAO header: %q", got)
	}

	// Disallowed origin rejected
	req = httptest.NewRequest(http.MethodGet, "/api/auth/login", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty ACAO header, got %q", got)
	}
}

type memAuditStore struct {
	mu      sync.Mutex
	entries []AuditEntry
}

func (m *memAuditStore) InsertAuditLog(_ context.Context, e AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, e)
	return nil
}

func TestAuditLoggerHashesIP(t *testing.T) {
	store := &memAuditStore{}
	key := []byte(strings.Repeat("h", 32))
	al := NewAuditLogger(store, key, true)

	h := al.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/vaults", nil)
	req.Header.Set("CF-Connecting-IP", "203.0.113.42")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	al.Close()

	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.entries) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(store.entries))
	}
	entry := store.entries[0]
	if entry.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", entry.StatusCode)
	}
	wantHash := HashIP(key, "203.0.113.42")
	if entry.IPHash != wantHash {
		t.Fatal("IP hash mismatch")
	}
}
