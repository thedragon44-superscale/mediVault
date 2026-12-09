package middleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	cfAccessHeader         = "Cf-Access-Jwt-Assertion"
	defaultJWKSCacheTTL    = time.Hour
	defaultRefreshCooldown = 30 * time.Second
	maxJWKSBodyBytes       = 1 << 20 // 1 MiB
)

var allowedCFAlgs = []string{
	jwt.SigningMethodRS256.Alg(),
	jwt.SigningMethodRS384.Alg(),
	jwt.SigningMethodRS512.Alg(),
	jwt.SigningMethodES256.Alg(),
	jwt.SigningMethodES384.Alg(),
	jwt.SigningMethodES512.Alg(),
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// CFAccessVerifier validates Cloudflare Zero Trust Access JWT assertions using cached JWKS.
type CFAccessVerifier struct {
	disabled        bool
	teamDomain      string
	certsURL        string
	aud             string
	httpClient      *http.Client
	cacheTTL        time.Duration
	refreshCooldown time.Duration

	mu        sync.RWMutex
	keys      map[string]crypto.PublicKey
	lastFetch time.Time
}

// NewCFAccessVerifier builds a verifier targeting {teamDomain}/cdn-cgi/access/certs.
func NewCFAccessVerifier(disabled bool, teamDomain, aud string) *CFAccessVerifier {
	domain := strings.TrimRight(strings.TrimSpace(teamDomain), "/")
	if disabled {
		log.Printf("WARNING: Cloudflare Access JWT verification disabled (development mode only)")
	}
	return &CFAccessVerifier{
		disabled:        disabled,
		teamDomain:      domain,
		certsURL:        domain + "/cdn-cgi/access/certs",
		aud:             strings.TrimSpace(aud),
		httpClient:      &http.Client{Timeout: 10 * time.Second},
		cacheTTL:        defaultJWKSCacheTTL,
		refreshCooldown: defaultRefreshCooldown,
		keys:            make(map[string]crypto.PublicKey),
	}
}

// Middleware rejects any request missing a valid Cf-Access-Jwt-Assertion JWT.
func (v *CFAccessVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.disabled {
			next.ServeHTTP(w, r)
			return
		}
		assertion := strings.TrimSpace(r.Header.Get(cfAccessHeader))
		if assertion == "" {
			http.Error(w, "missing cloudflare access assertion", http.StatusUnauthorized)
			return
		}
		if err := v.VerifyToken(r.Context(), assertion); err != nil {
			http.Error(w, "invalid cloudflare access assertion", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// VerifyToken validates signature, issuer, audience, and expiry of a CF Access JWT.
func (v *CFAccessVerifier) VerifyToken(ctx context.Context, tokenStr string) error {
	if v.disabled {
		return nil
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods(allowedCFAlgs),
		jwt.WithIssuer(v.teamDomain),
		jwt.WithAudience(v.aud),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)

	var claims jwt.RegisteredClaims
	tok, err := parser.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid header")
		}
		return v.getKey(ctx, kid)
	})
	if err != nil {
		return err
	}
	if !tok.Valid {
		return errors.New("token invalid")
	}
	return nil
}

func (v *CFAccessVerifier) getKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	expired := time.Since(v.lastFetch) > v.cacheTTL
	v.mu.RUnlock()

	if ok && !expired {
		return key, nil
	}

	if err := v.refreshKeys(ctx, !ok); err != nil {
		// Fall back to cached key if present when transient JWKS fetch fails.
		if ok {
			return key, nil
		}
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	key, ok = v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("unknown jwk kid %q", kid)
	}
	return key, nil
}

func (v *CFAccessVerifier) refreshKeys(ctx context.Context, forceOnUnknown bool) error {
	v.mu.Lock()
	if time.Since(v.lastFetch) < v.refreshCooldown && (forceOnUnknown || len(v.keys) > 0) {
		v.mu.Unlock()
		return nil
	}
	v.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch cf jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch cf jwks: status %d", resp.StatusCode)
	}

	var body jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBodyBytes)).Decode(&body); err != nil {
		return fmt.Errorf("decode cf jwks: %w", err)
	}

	parsed := make(map[string]crypto.PublicKey, len(body.Keys))
	for _, k := range body.Keys {
		if k.Kid == "" {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return errors.New("cf jwks contained no usable signing keys")
	}

	v.mu.Lock()
	v.keys = parsed
	v.lastFetch = time.Now()
	v.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e <= 0 || n.Sign() <= 0 {
			return nil, errors.New("invalid rsa jwk")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported ec curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("ec jwk point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	default:
		return nil, fmt.Errorf("unsupported jwk kty %q", k.Kty)
	}
}
