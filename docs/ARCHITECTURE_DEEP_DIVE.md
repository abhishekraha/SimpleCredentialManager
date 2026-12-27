# Architecture Deep Dive

> **Maintainer reference:** This document describes the current runtime architecture as implemented in the repository. For the cryptographic model, threat analysis, and known limitations, see the [Security Model](security.md). For HTTP details, see the [Server API Reference](reference/server-api.md). Historical plans and specs live in the [Internal Documentation Index](internal/README.md).

## 1. System overview

```mermaid
flowchart TD
    subgraph Surfaces["User-facing surfaces"]
        ModernUI["Modern PySide6 UI\n(ModernMainWindow, CommandPaletteDialog,\nTrayPopoverWindow, SystemTrayManager)"]
        ClassicUI["Classic Tkinter UI\n(SimpleCredentialManagerUi.py)"]
        ModernCLI["Modern CLI (Typer + Rich)\n(cli/ModernCli.py, entry point scm)"]
        LegacyCLI["Legacy interactive CLI\n(SimpleCredentialManagerCli.py --legacy)"]
        WebUI["Web dashboard\n(server/static/index.html, app.js)"]
        RemoteClient["Remote desktop provider\n(RemoteVaultProvider + RemoteHttpClient)"]
    end

    subgraph Providers["Provider layer"]
        Local["LocalVaultProvider"]
        Remote["RemoteVaultProvider"]
        VDP["VaultDataProvider\n(abstract interface)"]
    end

    subgraph Service["Core service layer"]
        SMS["SecretManagerService\n(auth, lockout, CRUD, import/export,\nwipe, audit, migration trigger)"]
        TOTP["TotpService"]
        Health["PasswordHealthService\n(+ BreachChecker)"]
        Release["ReleaseUpdateService"]
        Clipboard["SecureClipboardManager"]
        Hotkey["GlobalHotkeyService"]
    end

    subgraph CryptoStorage["Crypto, persistence, and server"]
        Codec["CodecUtils\n(v4 Scrypt split-material + Fernet)"]
        Meta["SecretManagerMetaDataManager\n(.metadata verifier/lockout/UI pref)"]
        Storage["SqliteVaultStorage\n(vault.scmdb, row-level Fernet)"]
        Migrator["StorageMigrator\n(legacy flat files -> SQLite)"]
        Audit["AuditLogger\n(redacted JSONL)"]
        Server["ServerApp (FastAPI)\n+ gatekeeper + session manager\n+ DeviceRegistry + TransportCrypto"]
    end

    ModernUI --> VDP
    ClassicUI --> SMS
    ModernCLI --> SMS
    LegacyCLI --> SMS
    WebUI -->|HTTP API| Server
    RemoteClient --> VDP
    VDP --> Local --> SMS
    VDP --> Remote -->|HTTP API| Server
    Server --> SMS
    SMS --> TOTP
    SMS --> Health
    SMS --> Codec
    SMS --> Meta
    SMS --> Storage
    SMS --> Migrator
    SMS --> Audit
    SMS --> Clipboard
    ModernUI --> Health
    ModernUI --> Release
    ModernUI --> Hotkey
```

SCM separates presentation surfaces from vault logic:

- **Local surfaces** (modern PySide6 UI, modern CLI, legacy CLI, classic Tkinter UI) use `SecretManagerService` either directly or through `LocalVaultProvider`.
- **The modern UI and remote desktop client** interact with the `VaultDataProvider` interface so the same window/palette/tray widgets work against a local SQLite vault or a remote SCM server.
- **Server Mode** wraps the same `SecretManagerService` in a FastAPI app and adds device gating, sessions, and a static web dashboard.
- Helper services (`TotpService`, `PasswordHealthService`, `SecureClipboardManager`, `ReleaseUpdateService`, `GlobalHotkeyService`) are called by UIs/CLI and are not all routed through `SecretManagerService`.

## 2. Runtime components

| Area | Path | Responsibility |
|---|---|---|
| Core service | `dev/abhishekraha/secretmanager/core/SecretManagerService.py` | Authoritative facade: setup, authentication, lockout, secret CRUD, bulk insert, CSV/encrypted import/export, audit, UI preference, wipe, migration trigger. |
| Provider interface | `core/VaultDataProvider.py` | Interface implemented by local and remote providers. |
| Local provider | `providers/LocalVaultProvider.py` | Thin adapter over `SecretManagerService`. |
| Remote provider | `providers/RemoteVaultProvider.py` | Implements the provider interface via the server HTTP API; holds only an in-memory session token. |
| Remote HTTP client | `providers/RemoteHttpClient.py` | Stores device enrollment metadata in `remote_client.json`, sends `X-Device-Token`/session tokens, and encrypts POST/PUT request bodies with device-bound AES-256-GCM. |
| Crypto | `codec/CodecUtils.py` | Active v4 Scrypt key derivation and Fernet helpers; also contains unwired Argon2id/envelope helper functions. |
| Metadata | `model/SecretManagerMetaDataManager.py` | Loads/saves `.simpleCredentialManager.metadata` (salt, verifier, failed attempts, lockout expiry, UI preference) and validates passwords. |
| SQLite storage | `storage/SqliteVaultStorage.py` | Creates/maintains `vault.scmdb`, encrypts row fields with Fernet, computes HMAC blind indexes, reads/writes/decrypts records. |
| Migration | `storage/StorageMigrator.py` | Migrates legacy flat-file vaults into SQLite on first authentication and creates `.backup` copies. |
| Model | `model/Secret.py` | Credential object and `to_dict()` serialization. |
| TOTP | `core/TotpService.py` | RFC 6238 code generation/verification from Base32 secrets or `otpauth://` URIs. |
| Password health | `core/PasswordHealthService.py`, `utils/BreachChecker.py` | Entropy/weakness, reuse, stale checks, optional HIBP k-anonymity audit. |
| Clipboard | `utils/SecureClipboardManager.py` | Platform clipboard copy with privacy hints and 30-second hash-checked auto-clear. |
| Release updates | `core/ReleaseUpdateService.py` | GitHub release check with local cache. |
| Audit | `utils/AuditLogger.py` | Appends redacted JSONL events. |
| Modern UI | `ui/` | PySide6 window, auth dialog, command palette, tray manager/popover, themes, secret editor, TOTP widget. |
| Classic UI | `SimpleCredentialManagerUi.py` | Tkinter UI and launch dispatch. |
| Modern CLI | `cli/ModernCli.py` | Typer app (`scm`) for vault operations and server/device administration. |
| Legacy CLI | `SimpleCredentialManagerCli.py` | Interactive numbered menu and `--legacy` dispatch. |
| Server | `server/ServerApp.py` | FastAPI app, middleware gatekeeper/decryption, routes, static dashboard. |
| Device registry | `server/DeviceRegistry.py` | Atomic `devices.json` storage for enrollment token and device records. |
| Sessions | `server/SessionManager.py` | In-memory session tokens, idle timeout validation, vault locking on last session removal. |
| Transport crypto | `server/TransportCrypto.py` | HKDF-SHA256 + AES-256-GCM payload encryption/decryption. |

## 3. Files and paths

Defined in `config/SecretManagerConfig.py`:

```text
~/.simpleCredentialManager/                    # APP_HOME_DIR
  vault.scmdb                                  # encrypted SQLite vault
  vault.scmdb-wal, vault.scmdb-shm             # SQLite WAL/SHM while open
  .simpleCredentialManager.secret              # legacy flat vault (created on setup)
  .simpleCredentialManager.secret.backup       # backup created after migration
  secrets_export.csv                           # default CSV export target
  secrets_backup.scmbackup                     # default encrypted backup target

~/.config/.simpleCredentialManager/            # APP_CONFIG_DIR
  .simpleCredentialManager.metadata            # active salt/verifier/lockout/UI preference
  .simpleCredentialManager.audit.log           # JSONL audit trail
  devices.json                                 # server enrollment token + device records
  remote_client.json                           # remote client enrollment config (0600 on POSIX)
```

The package version is `v4.2.0` (`SecretManagerConfig.APP_VERSION`, kept in sync with `pyproject.toml`).

## 4. Authentication and vault lifecycle

1. **Fresh setup (`setup_master_password`)** creates a new random 16-byte salt, derives the Scrypt verifier/vault key split, writes `.metadata`, and writes an initial legacy `.secret` vault. The vault is left locked.
2. **First authentication (`authenticate`)**:
   - Checks lockout state from metadata; expired lockouts are cleared/persisted.
   - Verifies the password by deriving 64 bytes with Scrypt (`N=2^14`, `r=8`, `p=1`), base64url-encoding the first 32 bytes as verifier and the last 32 bytes as the Fernet vault key, and comparing the verifier with `hmac.compare_digest`.
   - On success, places the vault key in process-global `CodecUtils.DERIVED_KEY` and calls `_load_secrets()`.
   - `_load_secrets()` loads all secrets from `vault.scmdb` (if present). If SQLite storage is not yet present and legacy files exist, `StorageMigrator` migrates the legacy secret map into SQLite; active `.metadata` stays in place, any stale `.metadata.backup` is removed, and the legacy `.secret` is renamed to `.secret.backup`.
   - Failed attempts increment a persisted counter. From the third failure onward, lockout is exponential: 30s, 60s, 120s, ... capped at 900s.
3. **Unlocked operation** keeps the full decrypted `name -> Secret` map in `SecretManagerService._secrets`. CRUD operations mutate this dictionary and then `_persist_secrets()` deletes and reinserts the `secrets` table rows under the derived key.
4. **Locking** (`lock_vault()`) clears `_secrets`, clears/zeroes `CodecUtils.DERIVED_KEY`, and audits the lock. Server sessions also lock the vault when the last active session is removed.

If a prior release left only `.metadata.backup` while `vault.scmdb` exists, `SecretManagerService.initialize()` / `_require_metadata()` restores the active `.metadata` file from the backup and removes the backup. When active metadata exists, any leftover `.metadata.backup` is removed instead. Migration itself runs only during `authenticate()` when `StorageMigrator.is_migration_needed()` is true (legacy metadata or secret exists and `vault.scmdb` is absent).

## 5. Cryptographic and storage details

### Active key derivation and encryption

- KDF: `Scrypt(salt=16-byte random salt, n=2^14, r=8, p=1, length=64)` over UTF-8 master password.
- Split: first 32 bytes → base64url verifier stored in `.metadata`; last 32 bytes → base64url Fernet key.
- Process key: mutable `bytearray` in `CodecUtils.DERIVED_KEY`; cleared with `SecureBuffer`/`zero_buffer` on lock and failed verification.
- Row encryption: `Fernet(vault_key)` over UTF-8 fields. Fernet provides AES-128-CBC confidentiality and HMAC-SHA256 authentication.
- Blind index: `HMAC-SHA256(blind_key, name.strip().lower())` hex digest, where `blind_key = HKDFExpand(SHA256, vault_key, info=b"scm-blind-index-key-v1", 32)`. Used for exact-name equality updates/lookups.
- Encrypted backup files (`.scmbackup`): JSON envelope encrypted with Fernet under a key derived from a user-supplied backup password (`CodecUtils`/backup helpers in `SecretManagerService`).

Argon2id (`derive_master_km`), KEK/DEK envelope helpers (`expand_km_keys`, `wrap_dek`, `unwrap_dek`), and their metadata fields are present in the codebase but are **not wired into active authentication, vault encryption, migration, or master-password change**. `argon2-cffi` is an optional extra and absent from `requirements.txt`/CI.

### SQLite schema

`vault.scmdb` is opened with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA foreign_keys=ON`.

```sql
CREATE TABLE vault_meta (
    version INTEGER PRIMARY KEY,
    salt BLOB NOT NULL,
    kdf_algorithm TEXT NOT NULL,
    kdf_params TEXT NOT NULL,
    wrapped_dek BLOB NOT NULL,
    lockout_data TEXT,
    created_at TEXT NOT NULL,
    preferred_ui TEXT DEFAULT 'modern'
);

CREATE TABLE secrets (
    id TEXT PRIMARY KEY,
    blind_index TEXT NOT NULL,
    name_encrypted BLOB NOT NULL,
    username_encrypted BLOB NOT NULL,
    payload_encrypted BLOB NOT NULL,
    category TEXT DEFAULT 'login',
    is_favorite INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT
);

CREATE INDEX idx_secrets_blind ON secrets(blind_index);
CREATE INDEX idx_secrets_fav ON secrets(is_favorite);
CREATE INDEX idx_secrets_cat ON secrets(category);
```

- `payload_encrypted` decrypts to JSON containing `password`, `url`, `comments`, `totp_secret`, and `tags`.
- `category`, `is_favorite`, timestamps, `blind_index`, and record rows remain visible in plaintext/metadata form in the database; only the name/username/payload fields are encrypted. The full decrypted records are loaded into memory on unlock.
- `vault_meta` mirrors lockout and UI preference data for compatibility and can be updated alongside `.metadata`; `.metadata` remains the active password verifier/salt source.

### Master-password change

`change_master_password()` checks the current password, replaces the verifier in `.metadata` using the **existing salt**, re-derives the vault key, and re-encrypts/persists all secrets under the new key. It is host-only (local CLI/classic UI); `RemoteVaultProvider` raises `NotImplementedError`.

## 6. Interfaces

### Modern PySide6 UI

- `ui/__init__.py` (`run_modern_ui`) selects palette, tray, or full window startup and wires `GlobalHotkeyService`, `SystemTrayManager`, `ModernAuthDialog`, and `ModernMainWindow`.
- `ModernMainWindow` provides the three-pane layout (sidebar with categories/tags/favorites/security health, credential list, detail panel with click-to-copy, TOTP countdown, password generator, and actions), theme toggle (in-session dark/light), UI preference switch, and a 60-second inactivity timer.
- `CommandPaletteDialog` provides floating search and shortcuts (`Enter` copy password, `Ctrl+C` username, `Ctrl+T` TOTP, `Ctrl+O` open full window).
- `TrayPopoverWindow` / `SystemTrayManager` provide quick search, favorites with live TOTP, lock/open, and **Switch Backend...** between local and remote.
- `ModernAuthDialog` handles local setup/unlock, remote device enrollment/fingerprint/approval polling, and master-password unlock; remote mode hides local wipe and raises `NotImplementedError` for host-only operations.

### Classic Tkinter UI and legacy CLI

- `SimpleCredentialManagerUi.py` dispatches to modern UI by default or the classic Tkinter UI (`--classic`/`--tkinter`), using the saved UI preference when no flag is supplied.
- Classic UI covers CRUD, bulk insert, CSV/encrypted backup export/import, master-password change, lock/wipe, and release update checks.
- Legacy CLI (`SimpleCredentialManagerCli.py --legacy` or `scm interactive`) exposes the numbered menu for the same administrative operations.

### Modern CLI

- Typer app in `cli/ModernCli.py`: `interactive`, `list`, `get`, `add`, `totp`, `health`, and `server start` / `server devices list|approve|revoke|token`.
- No subcommand calls `interactive` (legacy menu). `--legacy` is handled by `SimpleCredentialManagerCli.py` dispatch.
- Full option details are in the [CLI Reference](reference/cli.md).

## 7. Server Mode architecture

- `create_app(service=None, registry=None, session_manager=None, prefix="")` builds the FastAPI app.
- **Gatekeeper middleware** strips the configured prefix (or matching `X-Forwarded-Prefix`), exempt-checks public/static/enrollment/device-status/docs paths, and requires an approved `X-Device-Token` for everything else. Denials return `404 {"detail": "Service unavailable"}` and log warning-level diagnostics without raw tokens.
- **Transport decryption** runs in the same middleware for `POST`/`PUT`/`PATCH` JSON bodies shaped `{"iv","ciphertext"}`, decrypting with the request's device token before routing. Plain JSON is accepted; responses are not encrypted.
- **Device registry** stores one enrollment token plus device records (`device_id`, `device_name`, `client_ip`, `fingerprint`, `status`, timestamps) in `devices.json` with atomic temp-file + `os.replace` writes. `request_enrollment` returns a one-time `device_token`; only its SHA-256 fingerprint is stored. Reads happen per request, so host CLI approve/revoke changes apply on the next request.
- **Sessions** are stored in memory by `ServerSessionManager` (`session_token -> device_id, created_at, last_active`). `validate_session()` enforces the 60-second idle timeout and refreshes `last_active`; terminating the last session locks the vault. There is no background sweeper in `ServerApp`. The explicit `/api/v1/auth/lock` route terminates the presented token and locks immediately.
- **Static dashboard** (`server/static/`) handles enrollment (`/enroll`), pending approval polling, unlock/lockout display, secret CRUD, TOTP display, and session storage (`localStorage` for device enrollment, `sessionStorage` for session token). Its WebCrypto encryption helper falls back to plaintext requests if WebCrypto fails.
- **Remote desktop provider** mirrors this flow: `RemoteHttpClient` persists enrollment config in `remote_client.json`, encrypts request bodies when a device token exists, decrypts any encrypted response envelope opportunistically, and `RemoteVaultProvider` never writes secrets to disk. The server currently returns plaintext JSON responses, so TLS is required in production.

## 8. Tests and verification

- Test suite: `python -m unittest discover -s tests -v` (offline, deterministic; mocks HTTP for HIBP, GitHub releases, and remote server; Qt tests skip when PySide6 is unavailable).
- Lint/type: `ruff check .`, `mypy dev` (targets Python 3.9).
- CI runs unittest on Windows/macOS/Linux with Python 3.11 and 3.14; OIDC/packaging workflows publish binaries and the GitHub Pages site.
