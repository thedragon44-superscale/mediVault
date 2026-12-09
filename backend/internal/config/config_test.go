package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setValidProdEnv(t *testing.T) {
	t.Helper()
	t.Setenv("APP_ENV", "production")
	t.Setenv("LISTEN_ADDR", "127.0.0.1:8443")
	t.Setenv("DATABASE_URL", "postgres://hv:secret@127.0.0.1:5432/healthvault?sslmode=disable")
	t.Setenv("JWT_SIGNING_KEY", strings.Repeat("a", 32))
	t.Setenv("AUDIT_IP_HMAC_KEY", strings.Repeat("b", 32))
	t.Setenv("CF_ACCESS_DISABLED", "false")
	t.Setenv("CF_ACCESS_TEAM_DOMAIN", "https://example.cloudflareaccess.com")
	t.Setenv("CF_ACCESS_AUD", "test-aud-tag")
	t.Setenv("TAURI_ALLOWED_ORIGINS", "tauri://localhost,http://tauri.localhost")
	t.Setenv("VAULT_STORAGE_DIR", "/var/lib/health-vault/blobs")
	t.Setenv("MINIO_ENDPOINT", "127.0.0.1:9000")
	t.Setenv("MINIO_ACCESS_KEY", "minio-key")
	t.Setenv("MINIO_SECRET_KEY", "minio-secret")
	t.Setenv("MINIO_BUCKET", "health-vault")
	t.Setenv("MINIO_USE_SSL", "false")
}

func TestLoadValidProduction(t *testing.T) {
	setValidProdEnv(t)

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8443" {
		t.Fatalf("unexpected ListenAddr: %q", cfg.ListenAddr)
	}
	if len(cfg.TauriAllowedOrigins) != 2 {
		t.Fatalf("expected 2 origins, got %d", len(cfg.TauriAllowedOrigins))
	}
}

func TestLoadRejectsNonLoopback(t *testing.T) {
	setValidProdEnv(t)
	t.Setenv("LISTEN_ADDR", "0.0.0.0:8443")

	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback error, got: %v", err)
	}
}

func TestLoadRejectsShortSecrets(t *testing.T) {
	setValidProdEnv(t)
	t.Setenv("JWT_SIGNING_KEY", "too-short")

	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "JWT_SIGNING_KEY") {
		t.Fatalf("expected short JWT_SIGNING_KEY error, got: %v", err)
	}
}

func TestLoadRejectsCFAccessBypassInProduction(t *testing.T) {
	setValidProdEnv(t)
	t.Setenv("CF_ACCESS_DISABLED", "true")

	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "CF_ACCESS_DISABLED") {
		t.Fatalf("expected CF_ACCESS_DISABLED rejection in prod, got: %v", err)
	}
}

func TestLoadRejectsWildcardOrigin(t *testing.T) {
	setValidProdEnv(t)
	t.Setenv("TAURI_ALLOWED_ORIGINS", "*")

	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected wildcard rejection, got: %v", err)
	}
}

func TestLoadDotEnvDoesNotOverrideProcessEnv(t *testing.T) {
	setValidProdEnv(t)
	t.Setenv("LISTEN_ADDR", "127.0.0.1:9001")

	envFile := filepath.Join(t.TempDir(), ".env")
	content := "LISTEN_ADDR=127.0.0.1:8080\n# comment\nMINIO_BUCKET=\"override-ignored\"\n"
	if err := os.WriteFile(envFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp env: %v", err)
	}

	cfg, err := Load(envFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9001" {
		t.Fatalf("process env should take precedence over .env, got %q", cfg.ListenAddr)
	}
	if cfg.MinIOBucket != "health-vault" {
		t.Fatalf("process env should take precedence over .env, got %q", cfg.MinIOBucket)
	}
}
