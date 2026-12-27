# Getting Started

This guide gets you from a fresh checkout to an unlocked local vault. If you want to host SCM for other devices, continue with the [Server Guide](server-guide.md).

## Requirements

- **Python 3.9 or newer** (the project targets Python 3.9 in `pyproject.toml` and CI).
- Either **`uv`** (recommended, fast virtual environment management) **or** standard `python` + `pip`.
- The modern desktop UI uses **PySide6**, installed by `requirements.txt`.
- The classic Tkinter UI requires your platform's Python Tk bindings (for example, `python3-tk` on Debian/Ubuntu).
- On Linux, clipboard copying works best with `wl-copy` (Wayland), `xclip`, or `xsel`. The app falls back to Tkinter or platform commands where available.
- Docker is optional and only needed for Server Mode.

> `argon2-cffi` is an optional extra. It is not required, and the active vault authentication path uses Scrypt.

## Install from source

Clone the repository first:

```bash
git clone https://github.com/abhishekraha/SimpleCredentialManager.git
cd SimpleCredentialManager
```

### Option 1: Using `uv` (recommended)

```bash
uv venv
uv pip install -r requirements.txt
# Optional: install editable CLI/GUI commands (`scm`, `scm-gui`)
uv pip install -e .
```

Run with `uv run` (or activate `.venv`):

```bash
uv run SimpleCredentialManagerUi.py
uv run SimpleCredentialManagerCli.py
```

### Option 2: Using `python` + `pip`

```bash
python -m venv .venv
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Activate the virtual environment first if your shell requires it:

```bash
# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

The packages expose two commands when installed as an editable package (`pip install -e .` or `uv pip install -e .`): `scm` and `scm-gui`. Running the repository scripts directly also works:

```bash
python SimpleCredentialManagerUi.py
python SimpleCredentialManagerCli.py
```

## Create your first vault

### Option A: Modern desktop UI

```bash
python SimpleCredentialManagerUi.py
```

1. On first launch, enter and confirm a master password. There is no password recovery if you forget it.
2. The vault is created locally. Keep the master password and a backup safe.
3. Use **+ New** to add a credential. You can add a username, password, URL, notes, category, tags, favorite flag, and an optional TOTP secret.

### Option B: Modern CLI

```bash
python SimpleCredentialManagerCli.py list
```

If no vault exists, the CLI prompts you to create and confirm the master password, then authenticates and lists the empty vault. Subsequent commands ask for the master password when needed.

```bash
# Add a login (prompts for the password if omitted)
python SimpleCredentialManagerCli.py add github --username alice --url https://github.com

# Or generate a password and add tags/category
python SimpleCredentialManagerCli.py add github --username alice --generate --category login --tags work,dev

# Retrieve it and copy the password to the clipboard
python SimpleCredentialManagerCli.py get github --clip

# Launch the legacy interactive menu
python SimpleCredentialManagerCli.py interactive
```

If `scm` is not on your `PATH`, use `python SimpleCredentialManagerCli.py` in place of `scm`.

## Where your files live

SCM uses two directories under your home folder:

```text
~/.simpleCredentialManager/
  vault.scmdb                 # Encrypted SQLite vault (created on first successful authentication/migration)
  vault.scmdb-wal             # SQLite WAL journal while open
  vault.scmdb-shm             # SQLite shared-memory index while open
  .simpleCredentialManager.secret       # Legacy flat vault (renamed to .backup after migration)
  .simpleCredentialManager.secret.backup
  secrets_export.csv          # Default location if you export CSV from legacy UI/CLI
  secrets_backup.scmbackup    # Default location if you export an encrypted backup

~/.config/.simpleCredentialManager/
  .simpleCredentialManager.metadata     # Salt, password verifier, lockout state, UI preference
  .simpleCredentialManager.audit.log    # JSONL audit events
  devices.json                          # Server Mode enrollment token and device registry
  remote_client.json                    # Saved enrollment for the remote desktop client
```

`~` means your user home directory. On Windows this is typically `C:\Users\<you>`.

## What happens on first unlock

Fresh setup writes the metadata verifier and a legacy secret file. On the first successful authentication, `StorageMigrator` sees that `vault.scmdb` is absent and migrates the vault:
- secrets are encrypted row-by-row into `vault.scmdb`,
- the active `.metadata` file is kept in place without creating a duplicate `.metadata.backup`,
- the legacy `.secret` file is renamed to `.simpleCredentialManager.secret.backup`.

The active `.metadata` file remains the source for the password verifier and lockout state, and lockout/UI preference are mirrored into SQLite when the vault exists. `.metadata` holds the salt and password verifier, not the Fernet vault key. Stale `.metadata.backup` copies are removed on startup once active metadata exists; if an older release left only `.metadata.backup` alongside an existing `vault.scmdb`, `SecretManagerService` restores active metadata from that backup on startup and then removes the backup.

## Choosing an interface

| Interface | Launch | Notes |
|---|---|---|
| Modern desktop UI | `python SimpleCredentialManagerUi.py` | Default when PySide6 is installed. `--palette` opens the command palette; `--tray` starts in the tray. |
| Classic desktop UI | `python SimpleCredentialManagerUi.py --classic` | Tkinter UI; includes CSV/encrypted backup import/export and master-password change. |
| Modern CLI | `python SimpleCredentialManagerCli.py` or `scm` | No subcommand opens the legacy-style interactive menu; `--legacy` forces it. |
| Remote desktop | `python SimpleCredentialManagerUi.py --remote <url>` | Enrolls and unlocks through an SCM server. See the [Server Guide](server-guide.md). |

The chosen UI preference is saved in metadata/SQLite. Explicit flags override the saved preference.

## Next steps

- Learn the interfaces in the [User Guide](user-guide.md).
- Review the active security model in [Security Model](security.md).
- If something fails, see [Troubleshooting](troubleshooting.md).
