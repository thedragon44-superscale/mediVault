package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const minSecretBytes = 32

type Config struct {
	AppEnv string

	ListenAddr string

	DatabaseURL string
	DBMaxConns  int32
	DBMinConns  int32

	JWTSigningKey   []byte
	AuditIPHMACKey  []byte
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration

	CFAccessDisabled   bool
	CFAccessTeamDomain string
	CFAccessAUD        string

	TauriAllowedOrigins []string

	VaultStorageDir string
	MaxUploadBytes  int64

	MinIOEndpoint  string
	MinIOAccessKey string
	MinIOSecretKey string
	MinIOBucket    string
	MinIOUseSSL    bool
}

// Load reads an optional .env file (without overriding already-set process env vars)
// and validates all required configuration. It fails fast on missing or weak secrets.
func Load(envPath string) (*Config, error) {
	if envPath != "" {
		if err := loadDotEnv(envPath); err != nil {
			return nil, err
		}
	}

	var errs []string
	require := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			errs = append(errs, fmt.Sprintf("%s is required", key))
		}
		return v
	}

	appEnv := strings.TrimSpace(os.Getenv("APP_ENV"))
	if appEnv == "" {
		appEnv = "production"
	}
	if appEnv != "production" && appEnv != "development" {
		errs = append(errs, fmt.Sprintf("APP_ENV must be 'production' or 'development', got %q", appEnv))
	}

	listenAddr := require("LISTEN_ADDR")
	if listenAddr != "" {
		if err := validateLoopbackAddr(listenAddr); err != nil {
			errs = append(errs, fmt.Sprintf("LISTEN_ADDR invalid: %v", err))
		}
	}

	databaseURL := require("DATABASE_URL")

	jwtKey := require("JWT_SIGNING_KEY")
	if jwtKey != "" && len(jwtKey) < minSecretBytes {
		errs = append(errs, fmt.Sprintf("JWT_SIGNING_KEY must be at least %d bytes", minSecretBytes))
	}

	auditKey := require("AUDIT_IP_HMAC_KEY")
	if auditKey != "" && len(auditKey) < minSecretBytes {
		errs = append(errs, fmt.Sprintf("AUDIT_IP_HMAC_KEY must be at least %d bytes", minSecretBytes))
	}

	cfDisabled, err := parseBoolEnv("CF_ACCESS_DISABLED", false)
	if err != nil {
		errs = append(errs, err.Error())
	}
	if cfDisabled && appEnv != "development" {
		errs = append(errs, "CF_ACCESS_DISABLED=true is only permitted when APP_ENV=development")
	}

	cfDomain := strings.TrimSpace(os.Getenv("CF_ACCESS_TEAM_DOMAIN"))
	cfAUD := strings.TrimSpace(os.Getenv("CF_ACCESS_AUD"))
	if !cfDisabled {
		if cfDomain == "" {
			errs = append(errs, "CF_ACCESS_TEAM_DOMAIN is required when Cloudflare Access is enabled")
		}
		if cfAUD == "" {
			errs = append(errs, "CF_ACCESS_AUD is required when Cloudflare Access is enabled")
		}
	}

	originsRaw := require("TAURI_ALLOWED_ORIGINS")
	var origins []string
	if originsRaw != "" {
		for _, part := range strings.Split(originsRaw, ",") {
			origin := strings.TrimSpace(part)
			if origin == "" {
				continue
			}
			if origin == "*" {
				errs = append(errs, "TAURI_ALLOWED_ORIGINS must not contain wildcard '*'")
				continue
			}
			origins = append(origins, origin)
		}
		if len(origins) == 0 {
			errs = append(errs, "TAURI_ALLOWED_ORIGINS must contain at least one explicit origin")
		}
	}

	vaultStorageDir := require("VAULT_STORAGE_DIR")
	minioEndpoint := require("MINIO_ENDPOINT")
	minioAccessKey := require("MINIO_ACCESS_KEY")
	minioSecretKey := require("MINIO_SECRET_KEY")
	minioBucket := require("MINIO_BUCKET")

	minioUseSSL, err := parseBoolEnv("MINIO_USE_SSL", true)
	if err != nil {
		errs = append(errs, err.Error())
	}

	accessTTL, err := parseDurationEnv("ACCESS_TOKEN_TTL", 15*time.Minute)
	if err != nil {
		errs = append(errs, err.Error())
	} else if accessTTL < time.Minute || accessTTL > time.Hour {
		errs = append(errs, "ACCESS_TOKEN_TTL must be between 1m and 1h")
	}

	refreshTTL, err := parseDurationEnv("REFRESH_TOKEN_TTL", 30*24*time.Hour)
	if err != nil {
		errs = append(errs, err.Error())
	} else if refreshTTL < time.Hour {
		errs = append(errs, "REFRESH_TOKEN_TTL must be at least 1h")
	}

	dbMaxConns, err := parseInt32Env("DB_MAX_CONNS", 10)
	if err != nil {
		errs = append(errs, err.Error())
	} else if dbMaxConns < 1 || dbMaxConns > 100 {
		errs = append(errs, "DB_MAX_CONNS must be between 1 and 100")
	}

	dbMinConns, err := parseInt32Env("DB_MIN_CONNS", 2)
	if err != nil {
		errs = append(errs, err.Error())
	} else if dbMinConns < 0 || dbMinConns > dbMaxConns {
		errs = append(errs, "DB_MIN_CONNS must be between 0 and DB_MAX_CONNS")
	}

	maxUploadBytes, err := parseInt64Env("MAX_UPLOAD_BYTES", 100*1024*1024)
	if err != nil {
		errs = append(errs, err.Error())
	} else if maxUploadBytes < 1024 {
		errs = append(errs, "MAX_UPLOAD_BYTES must be at least 1024")
	}

	if len(errs) > 0 {
		return nil, errors.New("invalid configuration: " + strings.Join(errs, "; "))
	}

	return &Config{
		AppEnv:              appEnv,
		ListenAddr:          listenAddr,
		DatabaseURL:         databaseURL,
		DBMaxConns:          dbMaxConns,
		DBMinConns:          dbMinConns,
		JWTSigningKey:       []byte(jwtKey),
		AuditIPHMACKey:      []byte(auditKey),
		AccessTokenTTL:      accessTTL,
		RefreshTokenTTL:     refreshTTL,
		CFAccessDisabled:    cfDisabled,
		CFAccessTeamDomain:  strings.TrimRight(cfDomain, "/"),
		CFAccessAUD:         cfAUD,
		TauriAllowedOrigins: origins,
		VaultStorageDir:     vaultStorageDir,
		MaxUploadBytes:      maxUploadBytes,
		MinIOEndpoint:       minioEndpoint,
		MinIOAccessKey:      minioAccessKey,
		MinIOSecretKey:      minioSecretKey,
		MinIOBucket:         minioBucket,
		MinIOUseSSL:         minioUseSSL,
	}, nil
}

func validateLoopbackAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("expected host:port: %w", err)
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return fmt.Errorf("host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port %q must be between 1 and 65535", portStr)
	}
	return nil
}

func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open env file %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("env file %q line %d: expected KEY=VALUE", path, lineNo)
		}
		key := strings.TrimSpace(k)
		if key == "" {
			return fmt.Errorf("env file %q line %d: empty key", path, lineNo)
		}
		val := strings.TrimSpace(v)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, val); err != nil {
				return fmt.Errorf("set env %q: %w", key, err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read env file %q: %w", path, err)
	}
	return nil
}

func parseBoolEnv(key string, def bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be boolean: %w", key, err)
	}
	return b, nil
}

func parseDurationEnv(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be valid duration: %w", key, err)
	}
	return d, nil
}

func parseInt32Env(key string, def int32) (int32, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s must be integer: %w", key, err)
	}
	return int32(n), nil
}

func parseInt64Env(key string, def int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be integer: %w", key, err)
	}
	return n, nil
}
