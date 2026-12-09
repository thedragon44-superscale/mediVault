# Health Vault — Phased CLI Build Handoff

## Project Overview
Multi-tenant, zero-knowledge, E2EE healthcare assistant and family care platform.
- **Backend:** Go (`127.0.0.1` loopback behind Cloudflare Tunnel + Zero Trust Access Service Tokens), PostgreSQL (`pgx/v5`), FlatBuffers WebSockets (`coder/websocket`), MinIO async sync worker (`minio-go/v7`).
- **Desktop Client:** Tauri v2 (Rust crypto core + OS keychain + Cloudflare Service Token header injection) + React/TS/Tailwind/`shadcn/ui` + `@cantoo/pdf-lib` client-side autofill.
- **Vault Model:** 1 org (family now, healthcare agencies later) -> isolated Patient Vaults (e.g., Mom, Dad) -> Admin holds wrapped DEKs for both; patients have zero cross-access.

---

## Phase 0: Workspace & Dependency Bootstrap (User-Executed)
- [x] `0.1` Initialize repo layout (`backend/`, `schemas/`, `migrations/`, `docs/`, Tauri v2 React/TS frontend).
- [x] `0.2` Install Go modules (`chi`, `pgx/v5`, `coder/websocket`, `google/flatbuffers`, `minio-go/v7`, `golang-jwt/jwt/v5`, `argon2`, `uuid`).
- [x] `0.3` Install Rust crates in `src-tauri` (`argon2`, `hkdf`, `sha2`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `rand_core`, `zeroize`, `keyring`, `reqwest`, `tokio-tungstenite`, `flatbuffers`).
- [x] `0.4` Install frontend packages (`zustand`, `lucide-react`, `@cantoo/pdf-lib`, `flatbuffers`, `shadcn/ui` Base UI / Luma preset).

## Phase 1: Data & Wire Contracts
- [x] `1.1` Create `migrations/001_init.sql` (`organizations`, `users`, `vaults`, `vault_members`, `vault_records`, `documents`, `chat_messages`, `pdf_mapping_rules`, `audit_logs`).
- [x] `1.2` Create `schemas/health_wire.fbs` (`Opcode`, `EncryptedBlob`, `SyncBatch`, `WsEnvelope`) and verify `flatc` codegen for Go, Rust, and TypeScript.

## Phase 2: Hardened Go Backend (Pi 5)
- [x] `2.1` `backend/internal/config` + `backend/internal/db`: Fail-fast `.env` loader (no fallback secrets) and `pgx/v5` pool.
- [x] `2.2` `backend/internal/middleware`: Cloudflare Access `Cf-Access-Jwt-Assertion` JWKS verifier, app JWT (15m access + rotating refresh), strict Tauri-origin CORS, IP-hashed audit logger.
- [x] `2.3` `backend/internal/auth`: Register/login against `users.auth_hash` (Argon2id of client `AuthKey`), key-bundle fetch, offline recovery key swap, and Admin DEK re-grant endpoints.
- [x] `2.4` `backend/internal/ws`: Binary FlatBuffers WebSocket hub with `vault_members` ACL checks, `SYNC_REQ`/`SYNC_BATCH`, `RECORD_UPSERT`/`RECORD_DELETE`, and `CHAT_SEND`/`CHAT_DELIVERED` fan-out.
- [x] `2.5` `backend/internal/vault`: Authenticated HTTPS streaming upload/download for encrypted documents (UUID `object_key` only), local SSD write-through, and channel-triggered `minio-go/v7` background sync worker with `DOC_SYNC_UPDATE` WS push.
- [x] `2.6` `backend/internal/rules`: CRUD endpoints for non-sensitive `pdf_mapping_rules`.

## Phase 3: Tauri v2 Rust Crypto & Network Core
- [ ] `3.1` `src-tauri/src/crypto/kdf.rs`: `Argon2id` -> `HKDF-SHA256` split (`AuthKey` vs. `KEK`), `zeroize` session vault state in Rust memory.
- [ ] `3.2` `src-tauri/src/crypto/keys.rs`: `X25519` + `Ed25519` keypair generation, KEK wrapping, offline Recovery Key generation/unwrapping, and `vault_members` DEK wrap/unwrap.
- [ ] `3.3` `src-tauri/src/crypto/aead.rs`: `XChaCha20-Poly1305` record/message encrypt/decrypt with AAD binding (`vault_id|sender_id|item_id|seq_num`) + `Ed25519` sign/verify; chunked streaming file encrypt/decrypt for PDFs.
- [ ] `3.4` `src-tauri/src/net/`: Authenticated HTTP & FlatBuffers WS client injecting `CF-Access-Client-Id` / `CF-Access-Client-Secret` headers from OS keychain; Tauri IPC commands exposed to React.

## Phase 4: React UI & Client-Side PDF Autofill
- [ ] `4.1` Auth, Session Lock & Offline Recovery UI (login, printable recovery sheet modal, Admin vault creation + parent onboarding/re-grant).
- [ ] `4.2` Zustand decrypted-memory store + client-side search index + Admin Vault Switcher (strictly isolated per `vault_id`).
- [ ] `4.3` Core Vault Modules: Master Profile, Medications, Insurance/Accommodations Battle Log, Appointments, and Credentials Vault (single-item on-demand reveal).
- [ ] `4.4` E2EE Messaging UI (per-vault thread between Admin and Patient, live WS delivery + signature verification badge).
- [ ] `4.5` Document Vault UI (client-side encrypt -> HTTPS upload, live MinIO sync badge, decrypt-to-disk download).
- [ ] `4.6` Client-Side PDF Autofill Studio (`@cantoo/pdf-lib` AcroForm inspector, live editable `pdf_mapping_rules` table, local fill/flatten, optional encrypted save to Document Vault).

## Phase 5: Pi 5 Deployment & Security Hardening
- [ ] `5.1` Bind Go server strictly to `127.0.0.1:<port>`; create sandboxed `health-vault.service` (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `ReadWritePaths` scoped to vault dir).
- [ ] `5.2` Configure Cloudflare Access Service Token policy on the dedicated subdomain and verify unauthenticated browser/curl requests are dropped at the edge.
- [ ] `5.3` End-to-end verification drill: cross-vault isolation test (Mom cannot decrypt Dad), offline MinIO queue/reconnect test, and offline Recovery Key + Admin DEK re-grant drill.

---

## First-Turn CLI Kickoff Prompt
Copy and paste this into your terminal CLI once `GEMINI.md` and `docs/health_vault_roadmap.md` are in the new repo root:

> Read `GEMINI.md` and `docs/health_vault_roadmap.md`. We are starting at **Phase 0**. Do not write code or run shell commands yet. Output a single batched code block of user-executed commands to scaffold the repo directories and initialize the Go, Tauri v2/Rust, and React/TS dependencies for Phase 0.1–0.4, then wait for my confirmation.
