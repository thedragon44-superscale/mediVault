package middleware

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const appJWTIssuer = "health-vault"

type claimsContextKey struct{}

// Claims represents verified application session identity attached to request context.
type Claims struct {
	UserID uuid.UUID `json:"uid"`
	OrgID  uuid.UUID `json:"org"`
	Role   string    `json:"role"`
	jwt.RegisteredClaims
}

// TokenManager issues and validates HS256 access tokens and CSPRNG refresh tokens.
type TokenManager struct {
	signingKey []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

// NewTokenManager constructs a TokenManager using a validated >=32-byte signing key.
func NewTokenManager(signingKey []byte, accessTTL, refreshTTL time.Duration) *TokenManager {
	keyCopy := make([]byte, len(signingKey))
	copy(keyCopy, signingKey)
	return &TokenManager{
		signingKey: keyCopy,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
	}
}

func (tm *TokenManager) AccessTTL() time.Duration  { return tm.accessTTL }
func (tm *TokenManager) RefreshTTL() time.Duration { return tm.refreshTTL }

// IssueAccessToken signs a short-lived HS256 JWT for the given user.
func (tm *TokenManager) IssueAccessToken(userID, orgID uuid.UUID, role string) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(tm.accessTTL)
	claims := Claims{
		UserID: userID,
		OrgID:  orgID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    appJWTIssuer,
			Subject:   userID.String(),
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(tm.signingKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}
	return signed, exp, nil
}

// VerifyAccessToken validates an HS256 access token and returns its Claims.
func (tm *TokenManager) VerifyAccessToken(tokenStr string) (*Claims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(appJWTIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(15*time.Second),
	)

	var claims Claims
	tok, err := parser.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		return tm.signingKey, nil
	})
	if err != nil {
		return nil, err
	}
	if !tok.Valid || claims.UserID == uuid.Nil || claims.OrgID == uuid.Nil {
		return nil, errors.New("invalid access token claims")
	}
	return &claims, nil
}

// GenerateRefreshToken creates a 256-bit CSPRNG refresh token and its SHA-256 DB hash.
func GenerateRefreshToken() (plaintext string, hash [32]byte, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate refresh token: %w", err)
	}
	plaintext = base64.RawURLEncoding.EncodeToString(raw)
	hash = HashRefreshToken(plaintext)
	return plaintext, hash, nil
}

// HashRefreshToken hashes a plaintext refresh token for lookup in refresh_tokens.token_hash.
func HashRefreshToken(plaintext string) [32]byte {
	return sha256.Sum256([]byte(plaintext))
}

// RequireAuth enforces Authorization: Bearer <access_token> on protected HTTP and WS routes.
func (tm *TokenManager) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
		if rawToken == "" {
			http.Error(w, "empty bearer token", http.StatusUnauthorized)
			return
		}
		claims, err := tm.VerifyAccessToken(rawToken)
		if err != nil {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
	})
}

// WithClaims stores Claims in context (used by middleware and unit tests).
func WithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, claims)
}

// ClaimsFromContext retrieves verified Claims from request context.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsContextKey{}).(*Claims)
	return c, ok && c != nil
}
