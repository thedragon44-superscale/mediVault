package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"health-vault/backend/internal/auth"
	"health-vault/backend/internal/config"
	"health-vault/backend/internal/db"
	"health-vault/backend/internal/middleware"
	"health-vault/backend/internal/rules"
	"health-vault/backend/internal/vault"
	"health-vault/backend/internal/ws"
)

func main() {
	envPath := os.Getenv("ENV_FILE")
	if envPath == "" {
		envPath = ".env"
	}

	cfg, err := config.Load(envPath)
	if err != nil {
		log.Fatalf("startup config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg)
	if err != nil {
		log.Fatalf("database init error: %v", err)
	}
	defer pool.Close()

	minioStore, err := vault.NewMinIOStore(
		cfg.MinIOEndpoint,
		cfg.MinIOAccessKey,
		cfg.MinIOSecretKey,
		cfg.MinIOBucket,
		cfg.MinIOUseSSL,
	)
	if err != nil {
		log.Fatalf("minio client init error: %v", err)
	}
	// Non-fatal startup check so local SSD write-through still operates if MinIO is offline.
	bucketCtx, bucketCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := minioStore.EnsureBucket(bucketCtx); err != nil {
		log.Printf("WARNING: minio bucket check deferred (offline resilience active): %v", err)
	}
	bucketCancel()

	auditLogger := middleware.NewAuditLogger(
		middleware.NewPGAuditStore(pool),
		cfg.AuditIPHMACKey,
		!cfg.CFAccessDisabled,
	)
	defer auditLogger.Close()

	tokenMgr := middleware.NewTokenManager(cfg.JWTSigningKey, cfg.AccessTokenTTL, cfg.RefreshTokenTTL)
	cfVerifier := middleware.NewCFAccessVerifier(cfg.CFAccessDisabled, cfg.CFAccessTeamDomain, cfg.CFAccessAUD)

	wsHub := ws.NewHub(ws.NewPGStore(pool), cfg.TauriAllowedOrigins)
	vaultStore := vault.NewPGStore(pool)
	syncWorker := vault.NewSyncWorker(vaultStore, minioStore, wsHub, cfg.VaultStorageDir, 30*time.Second)
	go syncWorker.Run(ctx)

	authHandler := auth.NewHandler(auth.NewPGStore(pool), tokenMgr, auditLogger, cfg.AuditIPHMACKey)
	vaultHandler := vault.NewHandler(vaultStore, minioStore, syncWorker, cfg.VaultStorageDir, cfg.MaxUploadBytes)
	rulesHandler := rules.NewHandler(rules.NewPGStore(pool))

	r := chi.NewRouter()
	r.Use(middleware.StrictCORS(cfg.TauriAllowedOrigins))

	// Local loopback health probe (for systemd / local monitoring)
	r.Get("/healthz", func(w http.ResponseWriter, req *http.Request) {
		pingCtx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pingCtx); err != nil {
			http.Error(w, "db_unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// All application API and binary WebSocket routes sit behind Cloudflare Access + IP-hashed audit logging
	r.Group(func(protected chi.Router) {
		protected.Use(cfVerifier.Middleware)
		protected.Use(auditLogger.Middleware)

		authHandler.RegisterRoutes(protected)
		vaultHandler.RegisterRoutes(protected, tokenMgr.RequireAuth)
		rulesHandler.RegisterRoutes(protected, tokenMgr.RequireAuth)

		protected.Group(func(wsGroup chi.Router) {
			wsGroup.Use(tokenMgr.RequireAuth)
			wsGroup.Get("/ws", wsHub.HandleWS)
		})
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("health-vault listening on %s (env=%s)", cfg.ListenAddr, cfg.AppEnv)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown error: %v", err)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}
}
