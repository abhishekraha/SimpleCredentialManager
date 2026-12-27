# User Guide

This guide covers day-to-day use of Simple Credential Manager on your own machine, plus using the desktop client against an SCM server.

## Desktop application (PySide6)

Launch the modern desktop interface:

```bash
python SimpleCredentialManagerUi.py
```

### Three surfaces

1. **Full workstation window** — three-pane layout with a sidebar, searchable credential list, and detail panel. Use it to add, edit, delete, favorite, copy, and inspect credentials and TOTP codes. Its status bar shows the active backend: `[Mode: Local DB]` or `[Mode: Remote Server: <url>]`.
2. **Command palette** — press `Ctrl+Shift+Space` (default global hotkey, subject to OS permissions and `pynput` availability) or launch with `--palette`. It opens centered on the monitor where the mouse cursor is and searches names, usernames, categories, and URLs. Use `Up`/`Down` to select a result, then:
   - `Enter` copies the password (30-second clipboard auto-clear timer) and dismisses the palette,
   - `Ctrl+C` copies the username,
   - `Ctrl+T` copies the current TOTP code,
   - `Ctrl+O` opens the selected credential in the full window,
   - `Esc` or losing focus dismisses the palette.
3. **System tray popover** — single-click the tray icon (or launch with `--tray` to start minimized). The slim flyout shows `Local`/`Remote` status, quick search across names and usernames, favorites first, and live TOTP codes; double-clicking a credential copies its password and dismisses the flyout. Footer buttons open the palette, lock the vault, or open the workstation window. Double-clicking the tray icon opens the full window.

The tray icon's right-click menu provides **Quick Flyout...**, **Command Palette**, **Open Workstation Window**, a read-only backend status line, **Lock Vault Now**, **Switch Backend...**, and **Quit SCM**. Opening any surface while locked prompts for the master password first. The modern UI includes a dark/light theme toggle for the session and saves your UI preference (`modern` or `classic`).

### Credential fields

Credentials support:

- name (unique identifier),
- username,
- password (with a generator in the add/edit dialog),
- URL,
- comments/notes,
- category (default `login`),
- tags,
- favorite flag,
- TOTP secret (Base32 secret or `otpauth://` URI; QR camera scanning is not implemented).

### Password health and HIBP

The modern UI includes password health checks and an optional HaveIBeenPwned k-anonymity audit. HIBP checks compute a SHA-1 hash locally (required because HIBP's public API only accepts SHA-1) and send only the first five characters to the HIBP API; matching is done locally. SHA-1 is **never** used to store, verify, or encrypt your vault credentials. The HIBP endpoint is contacted only when you explicitly run a breach audit.

### Switching between local and remote backends

In the modern UI you can switch between the local workstation database and a remote SCM server from the tray: **Switch Backend...**, choose **Local Workstation Database** or **Remote Encrypted SCM Server**, and enter the server URL. Switching locks the current vault first, clears in-memory session material, and updates all desktop surfaces; the new backend starts locked and prompts on next use. The two backends do not sync automatically.

Remote mode supports searching, viewing, adding, editing, and deleting credentials, TOTP generation, password generation, and password-health checks. Actions that must run on the vault host are not available through the remote desktop provider: initial master-password setup, changing the master password, wipe/reset, CSV or encrypted-backup export/import, and bulk insert. Use the host's local UI/CLI for those operations.

Remote enrollment is covered in the [Server Guide](server-guide.md#3-enroll-a-desktop-client).

### Scope and data boundaries

- SCM is a single-user vault: the desktop client works with one local vault or one remote server at a time. There is no cloud account, multi-server mesh, or automatic synchronization between backends.
- Server connection details are configured explicitly with `--remote <url>` or **Switch Backend...**. There is no automatic LAN/server discovery.
- Import/export for moving credentials between local and remote vaults is a manual step through the classic Tkinter UI or legacy CLI (CSV or encrypted `.scmbackup`). Switching backends never uploads or downloads vault contents.
- The desktop clients are native PySide6/Tkinter applications; there is no browser extension.
- Remote mode stores only enrollment configuration and the device token on disk (`remote_client.json`), never vault secrets. The server remains trusted with decrypted secrets while its vault is unlocked.

## Classic Tkinter UI

```bash
python SimpleCredentialManagerUi.py --classic
# or --tkinter
```

The classic Tkinter surface remains available for older workflows and includes CSV and encrypted-backup export/import, master-password change, bulk insert, lock/wipe controls, and release update checks. It uses the same local service and vault files.

## Modern CLI

```bash
scm --help
```

With no subcommand, `scm` starts the interactive menu. Use the full option list in the [CLI Reference](reference/cli.md). Common commands:

```bash
# List credentials in a table, optionally filtered
scm list
scm list --filter github
scm list --category login

# Retrieve metadata (password is hidden unless --show)
scm get github --clip
scm get github --show
scm get github --json

# Add a credential
scm add github --username alice --generate --category login --tags work,dev
scm add vpn --username alice --url https://vpn.example --totp "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"

# Generate a TOTP code
scm totp vpn --clip

# Run password health checks
scm health
scm health --breaches
```

Vault commands (`list`, `get`, `add`, `totp`, `health`) prompt for the master password. The CLI exits non-zero when authentication fails or a requested secret is missing; `server` commands do not unlock the vault.

## Legacy CLI

```bash
python SimpleCredentialManagerCli.py --legacy
```

The legacy interactive menu provides features that are not exposed as modern CLI subcommands:

1. Add Secret
2. Bulk Insert Secrets (CSV header `name,username,password,url,comments`)
3. View Secret
4. Update Secret
5. Delete Secret
6. List All Secrets
7. Export Secrets (CSV)
8. Export Encrypted Backup
9. Import Secrets (CSV / Encrypted Backup)
10. Change Master Password
11. Exit

Exports default to `~/.simpleCredentialManager/secrets_export.csv` and `~/.simpleCredentialManager/secrets_backup.scmbackup`. Treat CSV exports as plaintext; store them securely and delete them when no longer needed. Encrypted backups use a separate backup password you choose at export time.

Master-password changes re-encrypt all stored secrets under the new password (the active vault does not use a wrapped-DEK envelope). Changing the master password must be done on the machine/host that owns the vault; it is not available through the remote desktop provider.

## Lockout and wipe

- After 3 failed master-password attempts, the vault enters an exponential lockout: 30s, 60s, 120s, and so on up to 900s (15 minutes), persisted across restarts.
- After repeated failures, the desktop UI reveals a **Reset / Wipe** action and the CLI offers the wipe flow. Confirmation requires typing `WIPE`.
- Wiping removes the SQLite vault and its WAL/SHM files, active metadata, legacy files, and matching `.backup` files in the SCM directories. It does not delete audit logs, `devices.json`, or `remote_client.json`.

Locking the vault clears the derived key and in-memory secrets. The modern desktop window locks after 60 seconds of inactivity while its timer is running. In Server Mode, a session expires after 60 seconds without a validated request; expiry is checked when the session is next used (there is no background sweeper), and the vault locks when no active sessions remain. An explicit server lock request locks the vault immediately.

## Backups and migration

- **Back up `vault.scmdb` and `.metadata` together while the vault is locked.** Without the metadata salt/verifier, the database cannot be unlocked. Also copy the SQLite `-wal`/`-shm` files if present, or stop the app first for a consistent snapshot.
- **Migrating to a new machine:** copy `vault.scmdb` into `~/.simpleCredentialManager/` and `.metadata` into `~/.config/.simpleCredentialManager/` while the app is closed. The backup files are not required when the active files are present.
- **Legacy migration** is automatic on unlock. See the [Migration Guide](MIGRATION_V2_TO_V3.md) for verification and rollback details.
- **CSV export** is plaintext convenience data; it does not include TOTP secrets, categories, favorites, or tags. Use the encrypted backup or the full SQLite+metadata copy for complete backups.

## Audit log

Events are appended as JSONL to `~/.config/.simpleCredentialManager/.simpleCredentialManager.audit.log`. The logger redacts keys containing `password`, `token`, `verifier`, `clipboard_text`, `master`, `vault_key`, or `secret_value`. Never paste plaintext secrets into comments or URLs if you also share logs or exports.
