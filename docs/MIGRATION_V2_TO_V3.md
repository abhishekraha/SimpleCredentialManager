# Migrating from v2.x to v3.x (SQLite Vault)

This guide explains how Simple Credential Manager (SCM) moves an existing v2.x flat-file vault into the v3.x SQLite vault, what is preserved, how to verify the migration, and how to recover if something goes wrong.

> **Audience:** end users upgrading an existing local vault and maintainers troubleshooting migration. For current security details, see the [Security Model](security.md). For setup and normal usage, see [Getting Started](getting-started.md) and the [User Guide](user-guide.md).

## 1. What changes in v3

SCM v2.x stored the vault as flat files:

```text
~/.simpleCredentialManager/.simpleCredentialManager.secret
~/.config/.simpleCredentialManager/.simpleCredentialManager.metadata
```

SCM v3.x stores the vault in an embedded SQLite database with row-level encryption:

```text
~/.simpleCredentialManager/vault.scmdb
~/.simpleCredentialManager/vault.scmdb-wal
~/.simpleCredentialManager/vault.scmdb-shm
```

The active metadata file stays at:

```text
~/.config/.simpleCredentialManager/.simpleCredentialManager.metadata
```

| Area | v2.x flat-file vault | v3.x SQLite vault |
|---|---|---|
| Secret storage | Serialized flat file containing the whole vault | SQLite `secrets` table with one row per credential |
| On-disk encryption | Whole-vault serialization | Fernet encryption per name, username, and payload field |
| Exact-name lookup index | None | Deterministic HMAC-SHA256 `blind_index` column |
| Metadata | Flat metadata file | Active metadata file stays; lockout/UI preference are also mirrored into SQLite `vault_meta` when the DB exists |
| Durability | Rewrite of flat file | SQLite Write-Ahead Logging (`WAL`) |

### What does **not** change

Migration does not switch the vault to Argon2id or to a wrapped-DEK envelope. The active v3 vault still uses the v4 authentication path:

- **Scrypt** (`N = 16384`, `r = 8`, `p = 1`) derives 64 bytes from the master password and 16-byte salt.
- The first 32 bytes are the password verifier (stored base64url-encoded in `.metadata`).
- The last 32 bytes are the Fernet vault key (kept in process memory while unlocked and zeroed on lock).
- Secret fields are encrypted with **Fernet** (AES-128-CBC confidentiality plus HMAC-SHA256 authentication), not AES-256-GCM.
- The blind index key is derived from the vault key with `HKDFExpand(SHA256, info=b"scm-blind-index-key-v1")`, and the index value is `HMAC-SHA256(blind_key, name.strip().lower())`.

The repository contains optional Argon2id and KEK/DEK envelope helper functions, but they are not wired into authentication, migration, or master-password change. Older documents that describe an automatic Argon2id/envelope upgrade during migration are inaccurate.

The service still loads all decrypted secrets into memory on unlock. Search is performed over that in-memory map; the blind index is used for exact-name database updates/lookups, not for lazy decryption.

## 2. When migration runs

Migration is automatic and has no separate command or flag.

1. A fresh v3 setup writes `.metadata` and an empty legacy `.simpleCredentialManager.secret` file, and leaves the vault locked.
2. On `SecretManagerService.authenticate(master_password)`:
   - The password is verified against `.metadata`.
   - The derived vault key is loaded into memory.
   - `_load_secrets()` reads the legacy flat file if `vault.scmdb` does not exist yet.
   - `StorageMigrator.is_migration_needed()` returns true when **at least one legacy file exists** (metadata or secret) **and `vault.scmdb` does not exist**.
   - `StorageMigrator.migrate(master_password)` runs.
3. After a successful migration, the audit log records `vault_auto_migrated_to_sqlite` with the migrated secret count. The next authentication loads from `vault.scmdb`.

### Migration steps

`StorageMigrator.migrate()` performs the following:

1. Loads `.simpleCredentialManager.metadata` and validates the supplied master password. If the metadata file is missing or the password is invalid, migration raises an error before touching the database.
2. Derives the blind-index key from the current vault key and loads credentials from the legacy `.simpleCredentialManager.secret` file (if present).
3. Initializes `vault.scmdb` with the `vault_meta` and `secrets` tables and indexes.
4. Writes the `vault_meta` row with the salt, KDF information, lockout snapshot, and the current key bytes in the schema's `wrapped_dek` column (no envelope wrapping is performed in the active path).
5. Inserts every credential into `secrets` using Fernet encryption and the HMAC blind index. Each SQLite write is committed by its own connection context; there is **not** a single all-or-nothing transaction covering metadata plus every row.
6. On any exception while writing rows, the migrator attempts to unlink `vault.scmdb` and raises an error.
7. On success, finalizes the legacy files:
   - `.simpleCredentialManager.metadata` **stays active in place**. No `.metadata.backup` copy is created; any stale metadata backup is removed.
   - `.simpleCredentialManager.secret` is renamed to `.simpleCredentialManager.secret.backup`.
   - Cleanup failures are logged as warnings and do not fail the migration.

If migration raises, `SecretManagerService.authenticate()` records a `vault_auto_migration_warning` audit event and keeps the authentication session usable with the legacy data already loaded in memory. Migration is retried on a later successful unlock while the legacy files exist and `vault.scmdb` is absent.

> **If a failed migration leaves `vault.scmdb-wal` or `vault.scmdb-shm` behind:** the exception handler only unlinks the main `vault.scmdb` file. Stop the app, check the vault directory, and move any leftover `vault.scmdb*` files aside before retrying so the next attempt starts cleanly.

### Migration flow

```mermaid
flowchart TD
    Start(["Successful master-password verification"]) --> LoadLegacy["Load legacy secrets into memory"]
    LoadLegacy --> Needed{"Legacy metadata or secret exists AND vault.scmdb missing?"}
    Needed -- No --> NormalUnlock["Continue with current storage"]
    Needed -- Yes --> Validate["Load metadata and validate password"]
    Validate --> InitDB["Initialize vault.scmdb tables and indexes"]
    InitDB --> Insert["Encrypt each credential and insert row"]
    Insert --> Ok{"All rows written?"}
    Ok -- No --> Cleanup["Attempt to unlink vault.scmdb; log warning; keep legacy session usable"]
    Ok -- Yes --> Backup["Keep .metadata active; remove stale .metadata.backup; rename .secret to .secret.backup"]
    Backup --> Audit["Audit vault_auto_migrated_to_sqlite"]
    Audit --> NormalUnlock
```

## 3. What is preserved

Every legacy credential is converted to a `Secret` and written to the `secrets` table.

| Field | Storage in v3 |
|---|---|
| Name | `blind_index` (deterministic HMAC) plus Fernet-encrypted `name_encrypted` |
| Username | Fernet-encrypted `username_encrypted` |
| Password | Inside Fernet-encrypted `payload_encrypted` JSON |
| URL | Inside `payload_encrypted` |
| Comments / notes | Inside `payload_encrypted` |
| TOTP secret | Inside `payload_encrypted` |
| Tags | Inside `payload_encrypted` |
| Category | Plaintext `category` column (default `login`) |
| Favorite flag | Plaintext `is_favorite` column (`0`/`1`) |
| Created timestamp | `created_at` column |
| Updated timestamp | `updated_at` column |

The database also stores:

- `vault_meta`: salt, KDF algorithm/parameters, `wrapped_dek` bytes, lockout data, creation time, and UI preference.
- Visible metadata: row IDs, category, favorite flag, timestamps, and blind indexes remain readable in SQLite. Only name, username, and payload fields are encrypted.
- `.metadata` remains the active source for the password verifier, salt, lockout state, and UI preference. Lockout and UI preference values are also updated in `vault_meta` when the database exists.

## 4. Verify the migration

### Through the desktop UI

1. Start the modern desktop app (first launch prompts for the master password):

   ```bash
   python SimpleCredentialManagerUi.py
   ```

2. Confirm your credentials are listed with the expected usernames, categories, tags, favorite flags, comments, and TOTP entries.
3. Open **Security Health** to run the password-health audit.
4. Lock and unlock once to confirm the SQLite vault opens using the active `.metadata` file.

### Through the CLI

```bash
# List credentials
scm list

# Check one credential (password masked unless --show/--clip)
scm get <secret-name>

# Run the password health audit
scm health
```

If `scm` is not on `PATH`, use `python SimpleCredentialManagerCli.py` with the same arguments.

### On disk

Expected files after migration:

```text
~/.simpleCredentialManager/
  vault.scmdb                                  # active encrypted SQLite vault
  vault.scmdb-wal                              # while open
  vault.scmdb-shm                              # while open
  .simpleCredentialManager.secret.backup       # legacy encrypted secret file

~/.config/.simpleCredentialManager/
  .simpleCredentialManager.metadata            # active salt/verifier/lockout/UI preference
  .simpleCredentialManager.audit.log           # JSONL audit log
```

No `.metadata.backup` is created. Metadata holds the salt and password verifier (not the Fernet vault key); keeping a second copy would duplicate verifier material and could retain an old verifier after a master-password change.

Look for the migration event in the audit log:

```json
{"action": "vault_auto_migrated_to_sqlite", "count": 4}
```

(The audit logger adds its own timestamp and context fields.)

### Startup repair for older migrations

Some earlier v3 builds renamed `.metadata` to `.metadata.backup` during migration, leaving no active metadata file next to `vault.scmdb`. Current `SecretManagerService.initialize()` / `_require_metadata()` detects that repair case: if `.metadata` is missing, `.metadata.backup` exists, and `vault.scmdb` exists, it restores `.metadata` from the backup and then removes the backup. This repair runs whenever the service initializes or needs metadata, including lazy Server Mode initialization. When active `.metadata` exists, any leftover `.metadata.backup` is removed on startup.

## 5. Rollback and recovery

The migration keeps backup copies of the legacy files. However, current v3 surfaces (`--classic`, `--legacy`, `scm interactive`, modern UI/CLI, and Server Mode) all share the same `SecretManagerService` and will automatically migrate again on the next successful unlock whenever legacy files exist and `vault.scmdb` is absent.

There is **no runtime flag to disable auto-migration**. To inspect or use the restored legacy format without re-migrating, run a v2.x release/checkout. Otherwise, restoring the legacy files and launching v3 will migrate them again.

### Roll back to the migration-time state

> **Warning:** Secrets added or edited in v3 after migration exist only in `vault.scmdb`. Restoring the `.backup` legacy files returns the vault to its state at migration time. Back up `vault.scmdb` and the active `.metadata` first if you may want the newer data.

1. Close every SCM window, CLI process, and server.
2. Copy `vault.scmdb`, `vault.scmdb-wal`, `vault.scmdb-shm`, and the active `.metadata` to a safe location.
3. Remove the SQLite vault and journal files:

   ```powershell
   # Windows PowerShell
   Remove-Item "$HOME\.simpleCredentialManager\vault.scmdb*" -Force
   ```

   ```bash
   # Linux / macOS
   rm -f ~/.simpleCredentialManager/vault.scmdb*
   ```

4. Restore the legacy secret file:

   ```powershell
   # Windows PowerShell
   Rename-Item "$HOME\.simpleCredentialManager\.simpleCredentialManager.secret.backup" ".simpleCredentialManager.secret"
   ```

   ```bash
   # Linux / macOS
   mv ~/.simpleCredentialManager/.simpleCredentialManager.secret.backup \
      ~/.simpleCredentialManager/.simpleCredentialManager.secret
   ```

5. Check `.metadata`:
   - Keep the active `~/.config/.simpleCredentialManager/.simpleCredentialManager.metadata` unless you also need to revert metadata changes such as a later master-password change, in which case restore your own copy of the matching metadata from that time.
   - Current releases do not create `.metadata.backup`. If an older backup file exists and the active file is missing, restore that copy to `.metadata` while SCM is stopped.
6. Run a v2.x build to use the legacy vault without triggering v3 migration. If you start v3 instead, it will migrate the restored legacy files into a new `vault.scmdb` again on successful unlock.

### If migration keeps failing

- Confirm the master password works against the legacy vault and that `.metadata` is readable.
- Confirm `~/.simpleCredentialManager/` and `~/.config/.simpleCredentialManager/` contain the expected files.
- Remove stale `vault.scmdb*` files left by an interrupted attempt after copying them aside.
- Review the audit log for `vault_auto_migration_warning` and the reason string.
- See [Troubleshooting](troubleshooting.md#migration-and-recovery) for related recovery steps.

## 6. Related code and docs

- [`StorageMigrator.py`](../dev/abhishekraha/secretmanager/storage/StorageMigrator.py): migration detection, migration writes, cleanup, and legacy secret backup creation.
- [`SqliteVaultStorage.py`](../dev/abhishekraha/secretmanager/storage/SqliteVaultStorage.py): SQLite schema, Fernet field encryption, blind indexes, and metadata reads/writes.
- [`SecretManagerService.py`](../dev/abhishekraha/secretmanager/core/SecretManagerService.py): authentication, migration trigger, backup-metadata repair, lockout, and master-password change.
- [`CodecUtils.py`](../dev/abhishekraha/secretmanager/codec/CodecUtils.py): active Scrypt split-material derivation and blind-index key derivation (plus unwired Argon2id/envelope helpers).
- [Security Model](security.md): implemented cryptography and limitations.
- [Architecture Deep Dive](ARCHITECTURE_DEEP_DIVE.md): current service/storage/UI/Server Mode architecture.
