# GEMINI.md — Health Vault (Zero-Knowledge E2EE Care Platform)

## 1. Architecture & Non-Negotiable Invariants
- **Stack:** Go (`chi`, `pgx/v5`, `coder/websocket`, `flatbuffers`, `minio-go/v7`) on Raspberry Pi 5 + PostgreSQL + MinIO + Tauri v2 (Rust crypto core) + React/TypeScript/Vite/Tailwind/`shadcn/ui` (`lucide-react`, `zustand`, `@cantoo/pdf-lib`).
- **Zero-Knowledge Boundary:** The Go backend, PostgreSQL, and MinIO NEVER receive plaintext PII, medical records, portal credentials, PDF filenames, or encryption keys. All crypto (`Argon2id`, `HKDF`, `X25519`, `Ed25519`, `XChaCha20-Poly1305`) executes exclusively in Tauri's Rust layer.
- **No Keys in JS Storage:** Never store KEKs, DEKs, private keys, or refresh tokens in `localStorage`, `sessionStorage`, or unencrypted disk files. Hold keys strictly in Rust memory (`zeroize` on lock/exit) and tokens in OS keychain.
- **Strict Vault Isolation:** Every patient has an isolated `vault_id` with its own DEK. Access is enforced twice: SQL ACL (`vault_members`) and cryptographic key wrapping (`wrapped_dek`). Never allow cross-patient vault access.
- **Client-Side PDF Only:** All AcroForm inspection, rule-based autofill, and flattening happen locally in the frontend via `@cantoo/pdf-lib` using org-editable `pdf_mapping_rules`. Never parse or fill PDFs on the Pi 5.
- **Data-Driven Design:** Zero hardcoded PDF field matchers, roles, or UI constants. Store rules and configuration in PostgreSQL.
- **Binary WebSockets Only:** Use FlatBuffers (`schemas/health_wire.fbs`) over WebSockets for all state sync and E2EE chat. Never send JSON over WebSockets. Use authenticated HTTPS streaming strictly for encrypted file uploads/downloads.
- **Offline Recovery Only:** No email-PIN password resets. Use printable offline Recovery Keys (`recovery_wrapped_keys`) plus Admin vault DEK re-grant.

---

## 2. Token-Saving & Output Rules
- **Be Concise:** No preamble, no filler, no repeating unchanged code. Keep explanations tight and technical.
- **Scoped Reads Only:** Read only the exact file(s) needed for the current step. Never dump directories recursively or read `node_modules`, `src-tauri/target`, `dist`, or lockfiles (`package-lock.json`, `Cargo.lock`, `go.sum`). If exact paths are unknown, run a single scoped `find backend src src-tauri/src -maxdepth 3` first.
- **Targeted Edits:** Use surgical diffs for existing files; only output full drop-in files when creating them for the first time.
- **No Unnecessary Roadmap Rewrites:** Only check off `[x]` items in `docs/health_vault_roadmap.md` via small targeted edits or batched at the end of a phase. Never rewrite large markdown files to flip a single checkbox.

---

## 3. Workflow & Execution Rules
- **Plan Before Editing:** Briefly state the affected file(s), key design trade-offs, and security/edge cases, then wait for explicit user confirmation before writing or modifying code.
- **One Micro-Step Per Turn:** Work strictly one file or tightly coupled component group at a time following `docs/health_vault_roadmap.md`. Do not jump ahead.
- **Safe Local Verification:** Run scoped local checks after edits, state what you are running, and report only pass/fail plus any error lines—do not paste verbose build logs.
- **Forbidden Actions (Require Explicit Request):** Never run `git push`, SSH commands, `cloudflared` changes, destructive SQL (`DROP`, `TRUNCATE`, `DELETE` on prod data), or commands that print `.env` secrets/keys.

---

## 4. CLI Execution & Command Discipline

### User-Executed Commands (DO NOT RUN AUTONOMOUSLY)
Never execute the following via the shell tool. Output the exact command(s) in a single code block for the user to run in a separate terminal and wait for confirmation before proceeding:
- **Package & dependency management:** `npm install`, `npm ci`, `go get`, `go mod init`, `go mod tidy`, `cargo add`, `cargo update`
- **Directory scaffolding & boilerplate:** `mkdir -p`, `npm create tauri-app`, `shadcn` CLI init/add commands
- **Database migrations on live DBs:** `psql` schema drops/restores or production migrations
- **Git operations:** `git status`, `git add`, `git commit`, `git push`, `git checkout`
- **Long-running processes:** dev servers (`npm run tauri dev`, `npm run dev`, `go run`), PostgreSQL/MinIO daemons, or Cloudflare Tunnels

### CLI-Permitted Verification Commands (Quiet & Scoped Only)
You may run fast, targeted verification commands **only** when validating code you just edited:
- Scoped Go builds: `cd backend && go build ./cmd/server`
- Scoped Go tests: `cd backend && go test ./internal/<pkg>/...`
- Scoped Rust/Tauri checks: `cd src-tauri && cargo check -q` and `cd src-tauri && cargo test --lib -q`
- FlatBuffers schema checks: `flatc --go --ts --rust -o <out_dir> schemas/health_wire.fbs`
- Frontend type & bundle checks: `npx tsc --noEmit` and `npm run build`

**Output Cap Rule:** Always pass quiet flags (`-q`, `--silent`) or pipe potentially verbose output through `| tail -n 30` so terminal logs do not bloat the context window.

### Turn Discipline
- Batch related user-executed commands into a single instruction block rather than triggering one-command-per-turn round trips.
- Wait for explicit user confirmation after proposing file structures or shell commands before writing code.

---

## 5. Post-Step Checklist
- Report **token usage** for the step.
- Explicitly state **`STEP COMPLETE`** when the entire step and its verification pass.

---

## Commands for pi-remote access
**Not For You. The commands for pi-remote access are written here for my use**
```bash
ssh pi-remote
sudo systemctl daemon-reload
sudo systemctl restart health-vault
sudo systemctl status health-vault
systemctl list-units --type=service --state=running
```

---

## 6. Common Local Commands
```bash
# Verify Go server builds cleanly
cd backend && go build ./cmd/server

# Verify Tauri Rust core compiles cleanly
cd src-tauri && cargo check -q

# Verify frontend TypeScript types
npx tsc --noEmit

# Verify frontend production build
npm run build
```
