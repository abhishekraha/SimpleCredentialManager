# Security Model

This document describes what the current code actually does. It intentionally avoids claims about features that exist only as unconnected helpers or roadmap items.

## Active vault cryptography

### Key derivation and verification

Master-password derivation uses **Scrypt** with:

- `N = 2^14 = 16384`
- `r = 8`
- `p = 1`
- a random 16-byte salt stored in `~/.config/.simpleCredentialManager/.simpleCredentialManager.metadata`
- 64 bytes of derived material

The 64 bytes are split:

- **First 32 bytes:** base64url-encoded and stored as the password verifier. Verification uses `hmac.compare_digest`.
- **Last 32 bytes:** base64url-encoded and used as the Fernet vault key.

On successful verification the vault key is placed in the process-global `CodecUtils.DERIVED_KEY` bytearray. `clear_derived_key()` zeroes it and clears the reference when the vault locks.

### Vault storage

- Primary store: `~/.simpleCredentialManager/vault.scmdb` (SQLite, `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`).
- Tables: `vault_meta` and `secrets`.
- Each secret row stores `name_encrypted`, `username_encrypted`, and `payload_encrypted` (password, URL, comments, TOTP secret, tags) as **Fernet** tokens made with the derived vault key. Fernet provides AES-128-CBC encryption with HMAC-SHA256 authentication.
- `blind_index = HMAC-SHA256(blind_key, name.strip().lower())`, where `blind_key = HKDF-Expand(SHA256, vault_key, info="scm-blind-index-key-v1", length=32)`. Exact-name lookups use this index. `category` and `is_favorite` are stored in plaintext columns in the database.
- `created_at` and `updated_at` are stored as ISO timestamps.

**In-memory model:** Unlocking authenticates and then loads all decrypted secrets into `SecretManagerService._secrets` (via `SqliteVaultStorage.get_all_secrets`). The service operates on this in-memory dictionary while the session is unlocked. Persistence (`_persist_secrets`) deletes and re-inserts the `secrets` table rows for every save/update/delete/master-password change. Despite helper names suggesting per-record lazy reads, the active service reloads all secrets on unlock.

### Metadata, lockout, and migration

- `.simpleCredentialManager.metadata` holds the salt, verifier, failed-attempt counter, lockout expiry, and UI preference.
- Lockout is mirrored into `vault_meta` when the DB exists, but `.metadata` remains the active verifier source.
- Failed password attempts increment a persisted counter. After 3 failures, lockout doubles from 30 seconds up to 900 seconds (15 minutes).
- `StorageMigrator` migrates the legacy flat-file vault to SQLite on first authentication. The active `.metadata` file stays in place and `.simpleCredentialManager.secret` is renamed to `.simpleCredentialManager.secret.backup`. No `.metadata.backup` copy is created.
- Metadata contains the salt and password verifier (the Scrypt-derived verification half), not the Fernet vault key. It is still password-verification material that supports offline guessing, so duplicate/stale copies are avoided. Startup removes a stale `.metadata.backup` when active metadata exists, and master-password changes remove it as well.
- For an older broken migration where only `.metadata.backup` remains alongside an existing `vault.scmdb`, the active metadata file is restored from the backup on startup and the backup is then removed.

### Master-password change

`change_master_password()` verifies the current password, replaces the password verifier using the existing salt, re-derives the vault key, and re-encrypts every secret (persisting the whole vault under the new key). It is available on the local host service (classic UI/legacy CLI); the remote provider raises `NotImplementedError`.

### What is not active

The repository contains helper functions for Argon2id (`derive_master_km`), HKDF-derived KEK/auth keys, wrapped DEK envelope encryption, and blind-index key derivation from a DEK. These are **not** wired into active authentication, storage, migration, or master-password-change paths. `argon2-cffi` is optional and absent from `requirements.txt` and CI. Do not rely on envelope/instant-rotation claims found in older docs, the v3.0.0 changelog, or archived plans.

### Migration/tooling reality

- The modern CLI (`ModernCli.py`) has no export, import, bulk insert, or change-master-password commands. Those operations are in the legacy CLI (`SimpleCredentialManagerCli.py --legacy` / `scm interactive`) and classic Tkinter UI.
- Encrypted backups (`.scmbackup`) are encrypted with a user-supplied backup password using the same Fernet primitives in the service. CSV exports are plaintext and omit TOTP/category/tags/favorite fields.

## Memory, clipboard, and local hygiene

### SecureBuffer and key clearing

- `SecureBuffer` wraps mutable `bytearray` memory; `zero_buffer()` attempts native OS zeroing (`RtlSecureMemory`/`RtlZeroMemory` on Windows, `explicit_bzero`/memset on Unix) with a bytearray fallback.
- `CodecUtils.DERIVED_KEY` is a bytearray cleared through `zero_buffer` on lock/failed authentication.
- The service clears `_secrets` and the derived key on `lock_vault()`.

**Limitations:** Python strings are immutable and the service stores decrypted secrets as Python objects in `_secrets` while unlocked; the process cannot guarantee every transient copy is overwritten. Swap files, hibernation files, memory dumps, crash dumps, OS clipboard history, and a compromised host remain outside the app's control. Use full-disk encryption and lock the vault when not in use.

### Idle lock

- `SESSION_IDLE_LOCK_SECONDS = 60`.
- The legacy CLI uses timed input and the modern desktop window locks after 60 seconds of inactivity while its timer is running.
- Server sessions expire after 60 seconds without a validated request (`validate_session()` checks expiry and renews `last_active`). There is no scheduled background sweep in `ServerApp`; an expired session is rejected and removed on its next use, and the vault locks when no active sessions remain.
- Web dashboard clients poll `/api/v1/auth/status` for lockout and vault state, but that route does not validate the session. Session expiry is observed on the next protected secret/TOTP request (`401`), at which point the UI returns to the unlock screen. The browser tab does not have a client-side idle wipe beyond server session expiry and explicit lock.

### Clipboard protection

- `SecureClipboardManager.copy()` sets clipboard contents and schedules a 30-second daemon timer.
- Before clearing, it hashes the current clipboard text and clears only if the clipboard still contains the copied secret (it does not wipe something the user copied afterwards).
- Platform privacy hints:
  - **Windows:** sets `ExcludeClipboardContentFromMonitorProcessing` so Windows clipboard history/cloud sync ignores the item when supported.
  - **macOS:** sets `org.nspasteboard.ConcealedType` on the pasteboard.
  - **Linux:** uses `wl-copy` with `x-kde-passwordManagerHint` when available, or `xclip`/`xsel`; privacy hints depend on the tool/compositor.
- Fallbacks use `clip`, `pbcopy`, or Tkinter.

### TOTP handling

`TotpService` parses Base32 secrets and `otpauth://` URIs and generates RFC 6238 codes locally (6 digits, 30-second period, SHA-1 by default for RFC 6238 authenticator compatibility — not used for vault hashing). QR-code camera scanning is not implemented. TOTP secrets are stored in the encrypted `payload_encrypted` field.

### Password health and HIBP

`PasswordHealthService` scores entropy/complexity, detects reused passwords, flags stale entries, and optionally checks HaveIBeenPwned using k-anonymity:
- SHA-1 of the password is computed locally **solely because HIBP's public Pwned Passwords API only accepts SHA-1** (it is never used to store, verify, or encrypt vault credentials).
- Only the first 5 hex characters are sent over HTTPS to `api.pwnedpasswords.com`.
- The remaining hash suffix is compared locally.

For vault and transport security, SCM uses **Scrypt**, **Fernet (AES-128-CBC + HMAC-SHA256)**, **HMAC-SHA256 / HKDF-SHA256**, **SHA-256** fingerprints/tombstones, and **v2 X25519 + AES-256-GCM** transport encryption.

This network request is opt-in per audit run (`--breaches` in CLI or the UI breach action).

### Audit log

Events are appended as JSONL to `~/.config/.simpleCredentialManager/.simpleCredentialManager.audit.log`. `AuditLogger` redacts keys containing `password`, `token`, `verifier`, `clipboard_text`, `master`, `vault_key`, or `secret_value`. The log file is best-effort `0600` on POSIX when created. The trail is append-only by convention, not cryptographically tamper-evident; an attacker with file access can modify or delete it.

### Local-only and network behavior

- Local desktop/CLI mode does not upload credentials to any SCM service.
- Network calls can occur for: GitHub release update checks (with a local cache), optional HIBP audit, and Server Mode communication.
- Remote desktop mode stores only server URL, device enrollment metadata, and device token in `remote_client.json`; it does not cache vault secrets on disk. The server is still trusted with decrypted secrets while the vault is unlocked.

## Server Mode security

See the [Server Guide](server-guide.md) and [Server API Reference](reference/server-api.md) for operational details.

### Device enrollment and approval

- `DeviceRegistry` stores devices in `~/.config/.simpleCredentialManager/devices.json` in the server's config directory.
- One enrollment token (`secrets.token_urlsafe(32)`) is created on first use and can be rotated.
- Enrollment requires the vault to be initialized (`503` otherwise) and the correct secret query parameter (`403` otherwise).
- Enrollment returns a `PENDING` device record plus a one-time random `device_token` (`secrets.token_hex(32)`, 64 hex chars) and a SHA-256 `fingerprint` of that token. Only the fingerprint is stored in `devices.json`.
- Approval/revocation is a local host CLI operation (`scm server devices approve|revoke <fingerprint_or_id>`), not an API route.
- Approving or revoking updates `devices.json` atomically (`os.replace`).

### Gatekeeper and 404 defense

Middleware exempts:

`/`, `/healthz`, `/style.css`, `/app.js`, `/favicon.ico`, `/enroll`, `/api/v1/devices/enroll`, `/api/v1/devices/status`, `/docs`, `/openapi.json`, and `/static/...`.

All other requests require `X-Device-Token` whose fingerprint matches an `APPROVED` device. Missing or unapproved tokens receive `HTTP 404` with `{"detail": "Service unavailable"}` so internet scanners cannot distinguish protected endpoints or enumerate service behavior. The server logs warning-level details for rejections (method, path, client IP, device status/ID/fingerprint, approve hint) without raw tokens or enrollment secrets.

### Transport payload encryption

SCM Server Mode now supports **v2 X25519 bidirectional E2E encryption** (used by Python desktop/CLI/future MCP clients) alongside a legacy **v1 token-based fallback** (retained for the browser SPA until Phase 5 vendors pure-JS X25519 crypto for plain-HTTP LAN use).

#### v2 Protocol (X25519 + HKDF-SHA256 + AES-256-GCM)

- **Server keypair:** Persistent static X25519 keypair stored at `APP_CONFIG_DIR/server_key.json` (`0600` on POSIX). Its public key and SHA-256 fingerprint are displayed in `scm server start`, `scm server key --show`, and served at `GET /api/v1/devices/server-key`. Rotate anytime with `scm server key --rotate`.
- **Device keypair:** Each client generates its own X25519 keypair locally and sends **only its public key** during enrollment. `devices.json` stores `public_key` and `fingerprint = SHA-256(public_key)` — zero raw tokens or private keys.
- **Mutual pinning:** Clients pin the server's X25519 public key on enrollment, display the server fingerprint for out-of-band verification, and fail closed with `PermissionError` if the server key unexpectedly changes.
- **No secret in v2 headers/cookies:** Requests send only public/replay metadata (`X-Device-Id`, `X-Transport-Version: 2`, `X-Timestamp` ±60s, `X-Nonce` with 120s bounded `ReplayCache`). On v2, `Set-Cookie` is stripped from responses, session tokens travel **inside** the encrypted body (or encrypted `X-Session-Envelope` header on `GET`/`DELETE`), and sessions are bound to the authenticated `device_id`. Legacy v1 browser requests still use `X-Device-Token`/cookies and should use HTTPS/TLS.
- **Directional keys:** Separate keys derived via `HKDF-SHA256(X25519(priv, peer_pub), salt=b"scm-transport-v2", info=b"scm-c2s-v2" | b"scm-s2c-v2")` prevent reflection attacks.
- **AAD binding:** `v2|<direction>|<METHOD>|<subpath>|<device_id>|<timestamp>|<nonce>` binds every request body, `X-Request-Proof` (empty-body `GET`/`DELETE`), and encrypted response body to the exact endpoint, method, device, timestamp, and nonce.
- **Wire envelope (requests & responses):** `{"v": 2, "iv": "<base64 12B nonce>", "ciphertext": "<base64 ciphertext+tag>"}` with header `X-Transport-Version: 2`. Protected routes encrypt **both** requests and JSON responses (including errors).
- **Gatekeeper invariant:** Missing, unknown, `PENDING`, `REVOKED`, stale-timestamp, replayed-nonce, or invalid-proof/AAD requests return `HTTP 404 {"detail": "Service unavailable"}`.

#### v1 Legacy Fallback (browser SPA transition)

- Key derivation: `key = HKDF-SHA256(ikm=device_token, salt=b"scm-transport-v1", info=b"scm-payload-encryption-v1", length=32)`.
- Encryption: AES-256-GCM with a random 12-byte nonce (`{"iv": ..., "ciphertext": ...}`).
- Applies to `POST`/`PUT`/`PATCH` request bodies only; server responses remain normal JSON until the browser SPA migrates to v2 with vendored pure-JS crypto.

**Important limitations:**

- **Static-static X25519** protects against passive eavesdroppers on plain HTTP, but does not provide per-session forward secrecy if a long-term private key is later compromised.
- **TLS is still recommended** where available: URL paths, HTTP status codes, and timing/metadata remain visible without TLS.
- On plain non-localhost `http://`, browsers disable `window.crypto.subtle`; Phase 5 will vendor audited pure-JS X25519/AES-GCM for the browser dashboard.
- `/docs`, `/openapi.json`, `/api/v1/devices/server-key`, and `/healthz` are unauthenticated.

### Sessions

- `ServerSessionManager` stores sessions in memory (`session_token -> device_id, created_at, last_active`).
- Idle timeout defaults to 60 seconds; validating a session updates `last_active`.
- Unlock returns a session token in JSON and sets an HttpOnly, `SameSite=Strict` cookie (`scm_session`). Protected routes accept cookie, `X-Session-Token`, or `Authorization: Bearer`.
- Idle expiry is enforced when a session is validated (`validate_session()`), not by a background timer. Expiring or terminating the last session locks the vault and clears `CodecUtils.DERIVED_KEY`.
- Explicit `POST /api/v1/auth/lock` terminates the presented session token (if any) and calls `lock_vault()` immediately, even if other sessions exist.
- Sessions do not persist across server restart; clients must unlock again.

### Lockout in server mode

Server unlock uses the same `SecretManagerService.authenticate()` lockout logic. Failed attempts persist in metadata and return `401` with lockout details. The UI handles nested `lockout` data and disables unlock during the countdown.

### Server vault handling

- The server process uses the same `SecretManagerService` as local mode, so `_secrets` holds decrypted records in server RAM while unlocked.
- `devices.json`, metadata, and audit logs live on the config volume; `vault.scmdb` lives on the data volume. Back up both.
- The server does not implement per-device secret ACLs; every approved device that knows the master password can access the same vault.

## Threat model and residual risks

| Threat | Mitigation | Residual risk |
|---|---|---|
| Stolen vault file / backup | Row fields encrypted with Fernet; verifier separate; Scrypt slows offline guessing | Weak master passwords can be brute-forced offline; metadata verifier allows offline guessing checks. `category`, favorite flags, timestamps, and blind indexes remain in the DB. |
| Network scanning | Gatekeeper returns 404 `Service unavailable`; `/docs`, `/healthz`, `/enroll` remain reachable | The service can still be fingerprinted via allowed paths; `/docs` exposes API schema. |
| Eavesdropping on server traffic | AES-256-GCM payload encryption with device-token-derived key | Headers (including tokens) and URLs are not encrypted by the payload layer; TLS is mandatory. |
| Unapproved client access | Enrollment + local host approval + gatekeeper | Stolen device token or compromised approved device has API access (still needs master password). |
| Malware / memory scraping on host | Key zeroization on lock; 60s desktop idle timer; server session expiry on validation; clipboard auto-clear | Python process contains decrypted strings while unlocked; host compromise defeats local protections. |
| Clipboard leak | 30s auto-clear with hash check; OS privacy hints where supported | Other apps and OS clipboard behavior vary; Linux fallbacks may not set privacy hints. |
| HIBP query privacy | k-anonymity (5-char SHA-1 prefix only) | HIBP still sees the prefix and request metadata. |
| Audit tampering | Structured JSONL with redaction | Plain local file; not tamper-evident or remote-shipped. |
| Reverse-proxy misconfiguration | `--prefix` and `X-Forwarded-Prefix` support | Incorrect proxy config can break assets/enrollment; exposed `/docs` and no rate limiting in-app. |

## Hardening recommendations

- Use a long, unique master password and full-disk encryption.
- Keep `vault.scmdb` and `.metadata` backed up together while locked; encrypt backups at rest.
- Treat the host and server as trusted while unlocked; restrict OS account/file permissions on SCM directories.
- Use HTTPS/TLS and network allowlists for Server Mode; consider blocking `/docs` and `/openapi.json` at the proxy if not needed.
- Rotate the enrollment token after onboarding; revoke lost devices; review logs.
- Lock the vault when leaving a workstation and use the 30-second clipboard auto-clear behavior consistently.
- Do not rely on unimplemented Argon2id/envelope helpers or historical docs claims.
