# Changelog

All notable changes to this project are documented in this file.

## v4.2.0 - 2026-12-27

### Added
- **Browser SPA v2 X25519 (Plain-HTTP LAN Support):** Vendored audited, zero-CDN pure-JS crypto (`@noble/curves@1.8.1`, `@noble/ciphers@1.2.1`, `@noble/hashes@1.7.1`, 22.9 KB) into `dev/abhishekraha/secretmanager/server/static/vendor/scm-crypto-v2.bundle.js` (SHA-256 verified in `vendor/README.md`). Migrated `server/static/app.js` to full bidirectional v2 X25519 + HKDF-SHA256 + AES-256-GCM encryption with encrypted `_scm_session_token` / `X-Session-Envelope` headers and server key pinning.
- **Ephemeral Forward-Secrecy Primitives:** Added `derive_hybrid_session_key`, `encrypt_ephemeral_envelope`, and `decrypt_ephemeral_envelope` to `TransportCrypto.py` combining static and ephemeral X25519 secrets via HKDF-SHA256.
- **Modern Desktop UI Update Check:** Wired non-blocking, offline-safe `ReleaseUpdateService.check_for_updates()` into `ModernMainWindow` (status-bar notification when a newer release exists).
- **Tests:** Added ephemeral PFS tests and Python ↔ JS cross-compatibility test (using `node` when available) in `tests/test_transport_crypto_v2.py`.

### Fixed
- Synced remaining `scm server devices token --show` documentation references to `--generate` across `README.md`, `docs/device-registration.md`, `docs/server-guide.md`, `docs/troubleshooting.md`, and `docs/index.html`.

---

## v4.1.0 - 2026-12-27

### Breaking Changes
- **Lazy On-Demand Secret Fetching (`GET /api/v1/secrets`):** List endpoint now returns **metadata only** by default (`name`, `username`, `url`, `comments`, `category`, `is_favorite`, `tags`, `has_totp`, timestamps — omitting `password` and `totp_secret`). Full secrets are fetched on demand via `GET /api/v1/secrets/{name}` (pass `?include_secrets=true` only when explicitly required).

### Added
- Desktop UI (`ModernMainWindow`, `CommandPaletteDialog`) and Browser SPA (`server/static/app.js`) lazily fetch full secrets on **Show**, **Copy**, **Edit**, or **Check Leak**, clearing revealed passwords from the DOM on **Hide**.
- `scm version [--check]` command in `ModernCli.py` wired to `ReleaseUpdateService`.
- E2E assertions verifying `GET /api/v1/secrets` omits `password`/`totp_secret` and `GET /api/v1/secrets/{name}` returns the full encrypted record on demand.

---

## v4.0.0 - 2026-12-27

### Breaking Changes
- **v2 X25519 Bidirectional E2E Transport Encryption:** Python desktop/CLI clients now enroll using locally generated X25519 keypairs (sending only public keys) and pin the server's X25519 public key (`server_key.json`). No raw `device_token` is stored in `devices.json` or sent in headers for v2 clients. Existing v1 desktop clients must re-enroll to use v2 (legacy v1 fallback remains temporarily for the browser SPA).
- **Multi-user enrollment token CLI:** Replaced `scm server devices token --show` with `--generate` (also the default when no flag is given). Each call issues a unique single-use enrollment token with a 2-hour TTL (stored only as a SHA-256 hash).

### Added
- MCP-ready v2 transport primitives in `TransportCrypto.py` (X25519 key agreement, directional `HKDF-SHA256` keys `scm-c2s-v2` / `scm-s2c-v2`, `AES-256-GCM` envelopes with AAD binding, `X-Request-Proof`, ±60s timestamp check, DoS-safe bounded `ReplayCache`, and `ServerKeyManager`).
- `GET /api/v1/devices/server-key`, `scm server key --show|--rotate`, and Server X25519 fingerprint display in `scm server start` banner and `ModernAuthDialog`.
- Opaque `ENR-XXXXXX` reference codes on enrollment rejection (`403`) mapped to internal `ALREADY_USED` / `EXPIRED` / `UNKNOWN` reasons logged with hashed 24-hour tombstones.
- Structured, zero-secret server activity logging via `uvicorn.error` (vault unlock/failure/lock and secret list/get/create/update/delete).
- Automatic multi-OS binary packaging via `workflow_call` from `github-release.yml` into `package-binaries.yml`.
- Interactive, vendor-agnostic `AGENT_SETUP.md` linked from `README.md` and `docs/index.html`.
- Unit and E2E test suite `tests/test_transport_crypto_v2.py` and multi-user token pool tests.

### Fixed
- Fixed `get_current_device_id()` in `ServerApp.py` so it resolves `X-Device-Id` (v2) or looks up `device_id` from `X-Device-Token` (v1) instead of returning raw tokens.
- GitHub Pages (`docs/index.html`, `docs/assets/style.css`, `docs/assets/script.js`): combined Quickstart and Modes, added independent Native vs. Docker tabs, converted Mode 1/2 lists to compact tables, moved Documentation before Capabilities, fixed `.feature-list li` inline code wrapping, added consistent inline `code` styling, and added scroll-spy active navbar glow.

---

## v3.2.0 - 2026-12-27

### Added
- **Unified Multi-Surface Desktop Client**: Full PySide6 workstation window plus a floating Command Palette (`--palette`, default global hotkey `Ctrl+Shift+Space` when `pynput` and OS permissions allow) and a System Tray controller/popover (`--tray`, single-click flyout, favorites-first search, live TOTP codes, quick lock/open actions). Every surface prompts for authentication when the vault is locked.
- **Remote Desktop Provider & Backend Switching**: Connect the desktop client to SCM Server Mode with `--remote <url>` or tray **Switch Backend...**. Remote mode uses device enrollment with fingerprint display and pending-approval polling, AES-256-GCM request payload encryption over the approved device token, and never caches vault secrets locally. Host-only operations (first-time master-password setup, master-password change, wipe/reset, import/export, bulk insert) remain local.
- **Desktop Launcher Scripts**: Command Palette and System Tray launchers for Windows and POSIX, plus `scripts/launchers/create-desktop-shortcuts.ps1`.
- **Web Dashboard Diagnostics**: Server enrollment and gatekeeper responses now log actionable device IDs/fingerprints and approval commands without logging raw device tokens or enrollment secrets.

### Changed
- **Leaner Server Container**: Docker builds install only `container/requirements-server.txt` (server/runtime dependencies) instead of desktop GUI and build dependencies.
- **Documentation Reorganization**: Tracked documentation is now organized by audience (getting started, user guide, server guide, security model, troubleshooting, CLI and API references). Internal plans and specs remain local-only and untracked.

### Fixed
- **Vault Metadata Preservation During Migration**: SQLite migration keeps the active `.metadata` file in place and no longer creates a duplicate `.metadata.backup` (which would duplicate the salt/password verifier and could retain an old verifier after a master-password change). Stale metadata backups are removed on startup and password change; startup still restores active metadata from a legacy `.metadata.backup` and removes it when an older release left no active metadata beside `vault.scmdb`.
- **Web Dashboard Lockout & Timestamps**: Lockout banners read the API's nested `lockout` object, and credential detail timestamps use `created_at`/`updated_at` with legacy alias fallbacks.
- **Device Status & Remote Authentication**: `/api/v1/devices/status` returns pending-device details (fingerprint/ID/name), rejects missing/unknown/revoked tokens with the standard 404 response, and the remote provider surfaces connection and approval errors clearly.

## v3.1.0 - 2026-10-30
> **Documentation correction (2026-12-27):** Earlier wording called Server Mode "zero-dependency" and implied response payloads were encrypted. Server Mode requires `FastAPI`, `Uvicorn`, and the project's runtime dependencies. Device-bound AES-256-GCM encryption covers **request bodies only**; server responses are plaintext JSON and TLS is required in production. The 404 denial applies to protected endpoints for missing, pending, unknown, or revoked devices; exempt paths (`/healthz`, `/`, static assets, `/enroll`, enrollment/status routes, `/docs`, `/openapi.json`) remain reachable.

### Added
- **SCM Server Mode & Web Dashboard**: Self-hosted, modern dark-themed web dashboard and REST API (`FastAPI` + `Uvicorn`) supporting standalone hosting and reverse-proxy subpath integration (e.g. `/password/`; the `--prefix` value must include the leading slash).
- **Out-of-Band Physical Device Whitelisting**: Cryptographically secure device enrollment (`/enroll?secret=...`) requiring explicit local approval on the server host machine via `scm server devices approve <fingerprint>`.
- **Subtle Unauthorized Defense**: Returns nondescript `HTTP 404 Not Found` with `{"detail": "Service unavailable"}` for unauthorized devices on protected endpoints, preventing network probes from detecting service presence.
- **Device-Bound Transport Payload Encryption**: Automatic client-side and server-side AES-256-GCM encryption of POST/PUT/PATCH request JSON bodies (including master password and secret CRUD) keyed via HKDF-SHA256 derived from the approved device token. Responses remain plaintext JSON over TLS.
- **Docker Containerization**: `Dockerfile` and `docker-compose.yml` with non-root UID 10001, `/healthz` healthcheck, persistent volumes for vault data/config, and an `/usr/local/bin/scm` CLI alias.
- **Server CLI Commands**: Integrated `scm server start`, `scm server devices list`, `scm server devices approve`, `scm server devices revoke`, and `scm server devices token` subcommands into the modern CLI.

### Fixed
- Fixed session key derivation during authentication in `SecretManagerService` ensuring SQLite row decryption succeeds reliably on unlocked vaults.
- Fixed web dashboard session preservation across browser refreshes by normalizing session token keys and endpoints.
- Prevented premature device re-registration when a device is already approved.
- Prevented device enrollment requests on uninitialized server vaults.

## v3.0.0 - 2026-10-30
> **Documentation correction (2026-12-27):** Earlier wording described an active "Two-Tier Envelope Cryptography" pipeline (Argon2id, KEK/DEK, AES-256-GCM vault wrapping, $O(1)$ lookup) and listed `scm bulk` as a modern CLI command. At runtime, authentication uses the v4 **Scrypt split-material** model (`N=16384, r=8, p=1`), vault row fields are encrypted with **Fernet** (AES-128-CBC + HMAC-SHA256), the full decrypted vault is loaded into memory on unlock, and `scm bulk` does not exist (bulk insert remains in the legacy UI/CLI). Argon2id and envelope-KEK/DEK helpers (`derive_master_km`, `expand_km_keys`, `wrap_dek`, `unwrap_dek`) exist in `CodecUtils.py` but are **not wired** into authentication, storage, migration, or master-password change. Master-password changes re-encrypt all rows rather than re-wrapping a DEK. Theme toggle is session-local; only UI mode (`modern`/`classic`) is persisted.

### Added
- **Modern PySide6 Desktop GUI**: Full-featured 3-pane responsive desktop interface with session-local dark/light toggle, reactive live search, category grouping, tags, and favorites.
- **Modern Typer & Rich CLI**: Colored tabular CLI (`scm list`, `scm get`, `scm add`, `scm totp`, `scm health`). `scm interactive` drops into the legacy numbered menu; `--legacy` forces the legacy CLI.
- **HaveIBeenPwned Breach Checking**: Opt-in, privacy-preserving k-anonymity breach detection (`scm health --breaches` or UI action) with live status logs; the remote desktop provider does not perform breach checks.
- **Two-Factor Authentication (TOTP 2FA)**: RFC 6238 TOTP computation (6 digits, 30-second period, SHA-1 by default) with animated circular countdown arc in the UI and code generation in the CLI. There is no camera QR scanning.
- **Active v4 Key Derivation & Row Encryption**: Master password -> 64-byte Scrypt split material with 16-byte salt; first 32 bytes are the verifier stored base64url-encoded in `.metadata`, last 32 bytes become the Fernet vault key. Secret rows are Fernet-encrypted per field alongside a deterministic HMAC-SHA256 blind index for exact-name lookups.
- **SQLite WAL Storage Engine**: Embedded SQLite database (`vault.scmdb`) with Write-Ahead Logging and automatic migration from legacy file SerDe on first successful unlock.
- **Memory Hygiene & Clipboard Auto-Clear**: `SecureBuffer` mutable `bytearray` zeroization (native zeroing where available, bytearray fallback) and `SecureClipboardManager` with OS-level privacy hints where supported and 30-second background auto-clear.
- **Progress Animation & Live Activity Logs**: Real-time multi-step progress logging and indeterminate progress animation for vault health audits.
- **Click-to-Copy Everywhere**: Quick click-to-copy on username, password (even while masked), and TOTP code in the modern UI.
- **Server Mode & Docker Roadmap**: Architectural blueprint for containerized web server mode with Nginx `/password/` reverse proxy integration (implemented in v3.1.0).

### Changed
- Reorganized repository root: moved launcher scripts into `scripts/launchers/` and builder tools into `scripts/local-builder/`.
- Removed obsolete screenshots from `images/` to streamline repository footprint.
- Updated `SecretManagerService.update_secret` and `add_secret` to atomically handle renaming, categories, tags, favorites, and TOTP secrets with audit logging.
- Upgraded package version to `3.0.0` across all metadata and configuration files.

## v2.0.8 - 2026-04-19
### Changed
- Replaced the desktop upgrade prompt redirect with an in-place update flow that downloads and installs the latest tagged release into the current app directory.
- Added a GitHub source archive fallback URL for updates and improved automatic upgrade error handling in the desktop UI.

## v2.0.7 - 2026-04-06
### Added
- Added a password generator to the desktop add/edit secret dialog and the CLI secret entry flow.
- Added encrypted backup export with a dedicated backup password, plus import support for those encrypted backup files.

## v2.0.6 - 2026-03-30
### Changed
- Fixed a bug in the version check logic where cached release data was being used for the first 6 hours to save network cost

## v2.0.5 - 2026-03-30

### Added
- Added ability to change the master password

## v2.0.4 - 2026-03-30

### Added
- Added GitHub release update awareness across the app, including startup checks, UI footer status indicators, update prompts, and a 10-second CLI warning when a newer or stale release is detected.

## v2.0.3 - 2026-03-30

### Added
- Added automatic locking after 1 minute of inactivity.

## v2.0.2 - 2026-03-30

### Changed
- Updated the desktop UI so clicking the username field copies the username to the clipboard.
- Updated the desktop UI so clicking the URL field opens the stored link in the default browser.

## v2.0.1 - 2026-03-30

### Added
- Added bulk insert support in the desktop UI and CLI with comma-separated input.

## v2.0.0

### Added
- Added the first cross-platform desktop UI release.
- Introduced a shared backend path for UI and CLI workflows.
- Added UI launchers for Windows and POSIX environments.
- Added audit logger test coverage.

### Changed
- Enhanced centralized action auditing across setup, auth, vault actions, CRUD, import/export, listing, viewing, and clipboard copy.


## v1.1.1

### Changed
- Removed legacy `v2` and `v3` vault logic.
- Restricted support to `v4` vault metadata and key derivation.

## v1.1.0

### Added
- Added stronger fail-safe protections around authentication and vault access.
- Added lockout and backoff handling after repeated failed authentication attempts.
- Added audit logging for security-sensitive authentication events.
- Added key-derivation versioning to support safer cryptographic evolution over time.

### Changed
- Refined key management, serialization, and encryption/decryption flows for file-based secret storage.
- Improved project guidance and security notes in the documentation.

## v1.0.1

### Added
- Added CSV import and export support for stored secrets.

### Fixed
- Fixed a critical issue where newly added passwords could be written to the underlying pickle file in plaintext.

## v1.0.0

### Added
- Initial release of Simple Credential Manager.
- Added first-run setup with master password protection for the local vault.
- Added the core credential store with create, read, update, delete, and listing operations.
- Added basic authentication attempt limits and foundational project documentation.
