# Simple Credential Manager (SCM) — Agent Guide

Global guardrails live in `$HOME/.agents/AGENTS.md` — read and follow that file too.
Deep background: `README.md` and `docs/ARCHITECTURE_DEEP_DIVE.md`; when they conflict with code/config, trust the code (see crypto note below).

## Commands

- Install runtime deps (what CI installs):
  ```bash
  python -m pip install -r requirements.txt
  ```
  Optional dev/Argon2 extras: `python -m pip install -e ".[dev,argon2]"`.
- Run the full test suite (stdlib `unittest`; ~220 tests; CI matrix is Windows/macOS/Linux on Python 3.11 and 3.14):
  ```bash
  python -m unittest discover -s tests -v
  ```
  `pytest` is listed in dev extras/pyproject config, but CI and the tests use `unittest`.
- Single module or test:
  ```bash
  python -m unittest tests/test_<module>.py -v
  python -m unittest tests.test_<module>.<Class>.test_<method> -v
  ```
- Lint/typecheck (configured in `pyproject.toml`, not run in CI; install dev extras first):
  ```bash
  ruff check .
  mypy dev
  ```
  Ruff targets Python 3.9 and line length 100 (`E501` and `B008` are ignored for Typer/Black-style reasons); mypy targets Python 3.9.
- Standalone binaries: `scripts/local-builder/build-windows.ps1` (or `.bat`) and `build-unix.sh` produce `dist/SimpleCredentialManager-CLI[.exe]` and `dist/SimpleCredentialManager-UI[.exe]` (`.github/workflows/package-binaries.yml` uses the same names).
- Launch surfaces:
  - GUI: `python SimpleCredentialManagerUi.py` (modern PySide6 by default; flags `--palette`, `--tray`, `--remote URL`, `--classic`/`--tkinter`, `--modern`). Launchers for palette/tray variants live in `scripts/launchers/`.
  - CLI: `python SimpleCredentialManagerCli.py` or installed `scm` (defaults to Typer/Rich CLI; `--legacy` forces the numbered legacy CLI; `interactive` drops into the legacy menu).
  - Server: `scm server start --host 127.0.0.1 --port 8080 [--prefix /path]`; devices: `scm server devices list|approve|revoke|token [--show|--rotate]`; Docker: `docker compose -f container/docker-compose.yml up -d --build`.

## Architecture & edit boundaries

- Package root is `dev/abhishekraha/secretmanager/`.
  - `SimpleCredentialManagerUi.py` (`scm-gui` entry point) owns the classic Tkinter UI and dispatches to PySide6 modules in `ui/` (`ModernMainWindow`, `CommandPaletteDialog`, `TrayPopoverWindow`, `SystemTrayManager`). Modern UI is default; missing PySide6 is an error unless `--tkinter`/`--classic` or saved `classic` preference.
  - `cli/ModernCli.py` is the Typer app (`scm` entry point). Modern UI/CLI use `core/VaultDataProvider.py` -> `providers/LocalVaultProvider.py` (wraps `SecretManagerService`) or `providers/RemoteVaultProvider.py` (encrypted HTTP, never caches secrets locally; remote setup/change-master-password raise `NotImplementedError` because they are host-only).
- `core/SecretManagerService.py` is the authoritative facade for auth/lockout, secret CRUD, import/export, audit, UI preference, and legacy->SQLite migration. Helper services are called directly by UI/CLI/providers and should stay separate: `core/TotpService.py`, `core/PasswordHealthService.py` (+ `utils/BreachChecker.py`), `utils/SecureClipboardManager.py`, `core/ReleaseUpdateService.py`, `utils/GlobalHotkeyService.py`.
- Paths are defined in `config/SecretManagerConfig.py`:
  - `APP_HOME_DIR` = `~/.simpleCredentialManager` (`vault.scmdb`, legacy `.simpleCredentialManager.secret`, default CSV/backup exports).
  - `APP_CONFIG_DIR` = `~/.config/.simpleCredentialManager` (`.simpleCredentialManager.metadata`, JSONL audit log, `devices.json`, `remote_client.json`, release cache).
- Fresh setup writes `.metadata` + legacy `.secret`; the first successful `authenticate()` invokes `storage/StorageMigrator.py` to migrate secrets into SQLite WAL `vault.scmdb`, copy `.metadata` to `.metadata.backup` while keeping the active `.metadata` file, and rename `.secret` to `.secret.backup`. Metadata/verifier lives in `.metadata` (salt, Scrypt verifier, lockout, UI preference), with lockout/UI preference mirrored into SQLite `vault_meta`; `SecretManagerService` auto-restores `.metadata` from `.metadata.backup` if a prior migration moved it away while `vault.scmdb` exists. `storage/SqliteVaultStorage.py` encrypts row fields (name/username/payload) with Fernet under the derived key, stores password/url/comments/totp/tags in `payload_encrypted`, and uses lowercased HMAC-SHA256 `blind_index` for lookups. `SecretManagerService` loads all decrypted secrets into `_secrets` on unlock.
- Crypto reality check: active authentication (`SecretManagerMetaDataManager` -> `CodecUtils.verify_password` / `_build_session_material`) uses v4 split-material Scrypt (N=16384, r=8, p=1): first 32 bytes form the verifier, second 32 bytes become the Fernet vault key. `change_master_password()` re-encrypts all secrets. `CodecUtils.derive_master_km` / Argon2id / envelope KEK-DEK helpers exist but are not wired into `SecretManagerService`, metadata, or migration; do not assume README/docs claims about Argon2id/envelope encryption or instant DEK rotation match runtime.
- Server mode: `server/ServerApp.py` (`create_app(prefix=...)`) serves FastAPI API + static SPA + bundled read-only MCP endpoint (`POST /mcp` via `server/McpHandler.py`, strictly scoped to secrets tagged `mcp-allowed`; CLI `scm mcp enroll` and `scm mcp bridge` relay stdio JSON-RPC over v2 X25519 E2E). `DeviceRegistry.py` persists enrollment token/devices in `APP_CONFIG_DIR/devices.json`. `SessionManager.py` keeps sessions in memory and locks/zeroes the key when the last session idles out after `SESSION_IDLE_LOCK_SECONDS` (60s). `TransportCrypto.py` implements device-bound AES-256-GCM payload encryption using HKDF-SHA256 from the device token; `providers/RemoteHttpClient.py` persists client enrollment config (`server_url`, `device_id`, `device_token`, `fingerprint`, `device_name`) at `APP_CONFIG_DIR/remote_client.json` (0600 on POSIX). Desktop remote UI (`ui/ModernAuthDialog.py`) enrolls with the server enrollment secret, displays the device fingerprint, and polls `/api/v1/devices/status` while pending approval.

## Invariants & gotchas

- Path constants are imported with `from ... import ...` across modules (`SecretManagerService`, `StorageMigrator`, `SqliteVaultStorage`, `AuditLogger`, `DeviceRegistry`, `RemoteHttpClient`, etc.). Patching only `SecretManagerConfig.X` does not update existing bindings; in tests patch each consumer you exercise (e.g. `...core.SecretManagerService.VAULT_DB_FILE`, `...storage.StorageMigrator.SECRET_FILE`) or pass explicit paths. Always use `TemporaryDirectory` and never touch the real `~/.simpleCredentialManager` vault.
- `AuditLogger.audit_action`/`log_event` bind `AUDIT_LOG_FILE` as an import-time default argument; patching `SecretManagerConfig.AUDIT_LOG_FILE` alone will not redirect audit writes. For isolated service tests, patch `SecretManagerService.audit_action` (imported into that module) or pass `log_file=` directly when testing `AuditLogger`.
- `CodecUtils.DERIVED_KEY` is process-global mutable state. Call `CodecUtils.clear_derived_key()` in test `tearDown` and lock/wipe paths so unlocked sessions don't leak across tests. `setup_master_password()` leaves the vault locked; call `initialize()` before `authenticate()`/`get_lockout_status()` on existing vaults; `authenticate()` returns `(ok, message)`.
- `update_secret()` unconditionally overwrites `url` and `comments` with `""` when omitted (other optional fields preserve when `None`). Partial updates must pass existing `url`/`comments`; the server `PUT /api/v1/secrets/{name}` path only builds kwargs for non-null fields, so omitting them can wipe values.
- Server security invariants: the device gatekeeper must keep returning HTTP 404 `{"detail": "Service unavailable"}` for missing/unapproved device tokens (deliberate scanner defense, not a bug). Exempt paths include `/healthz`, `/`, static assets, `/enroll`, `/api/v1/devices/enroll`, `/api/v1/devices/status`, `/docs`, `/openapi.json`. `/api/v1/devices/status` enforces its own token check: approved -> `{"approved": true}`, valid `PENDING` token -> pending details with fingerprint, missing/unknown/revoked -> 404. Enrollment requires initialized vault (503 otherwise) and valid `?secret=` (403 otherwise). Gatekeeper denials and pending enrollments are logged as warnings (never log raw device tokens or enrollment secrets). Keep transport decryption middleware before route handling.
- Lockout/wipe: 3 failed attempts trigger exponential backoff from 30s up to 900s, persisted in metadata. `reset_vault_and_wipe_all()` deletes `.secret`, SQLite DB + WAL/SHM, metadata, and `.backup` files; UI/CLI require typing `WIPE`.
- Audit log (`utils/AuditLogger.py`) appends JSONL and redacts keys containing `password`, `token`, `verifier`, `clipboard_text`, `master`, `vault_key`, or `secret_value`. Never log plaintext secrets or keys; use `SecureBuffer`/`zero_buffer` for sensitive byte buffers and keep the 30s clipboard auto-wipe.
- Keep runtime code Python 3.9-compatible (`pyproject.toml` target py39 / mypy 3.9) despite the README badge saying 3.10+. `argon2-cffi` is optional and absent from `requirements.txt`/CI, so keep the Scrypt fallback working.
- Release/version: `.github/workflows/github-release.yml` parses `APP_VERSION` from `SecretManagerConfig.py` to create the `vX.Y.Z` release; keep `pyproject.toml` version in sync. `python-tests.yml` runs unittest on push/PR; `package-binaries.yml` attaches binaries on releases/tags; `docs/` is deployed to GitHub Pages only on `docs/**` pushes to `master`.
- Tests must stay offline and deterministic: mock HTTP for HIBP/GitHub release/remote server. Qt tests use `@unittest.skipUnless(HAS_QT, ...)`; `GlobalHotkeyService` must degrade gracefully when `pynput`/display is unavailable. Use synthetic placeholders for IPs/hostnames/paths per the global rules.
