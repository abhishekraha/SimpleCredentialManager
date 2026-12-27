# CLI Reference

This reference documents the commands and options currently implemented. For narrative workflows, see the [User Guide](../user-guide.md) and [Server Guide](../server-guide.md).

## Entry points

| Command | Purpose |
|---|---|
| `scm` | Installed console script (`scm = dev.abhishekraha.secretmanager.cli.ModernCli:main`). |
| `python SimpleCredentialManagerCli.py` | Runs the modern CLI (`ModernCli`). |
| `python SimpleCredentialManagerCli.py --legacy` | Forces the legacy interactive CLI. Any other arguments are passed to the modern CLI. |
| `scm interactive` | Modern command that launches the legacy interactive menu. |

When `scm` is run with no subcommand, the modern app invokes `interactive` (legacy menu). Authentication prompts appear for commands that access the vault.

## Modern CLI (`scm`)

### `scm interactive`

Launches the legacy interactive terminal menu. No options.

The legacy menu provides:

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

### `scm list`

List stored credentials in a Rich table.

| Option | Short | Description |
|---|---|---|
| `--filter TEXT` | `-f` | Case-insensitive text filter across name, username, URL, and comments. |
| `--category TEXT` | `-c` | Filter by exact category (case-insensitive; default category is `login`). |

### `scm get NAME`

Retrieve a credential by exact name.

| Argument/Option | Short | Description |
|---|---|---|
| `NAME` | — | Exact secret name (required). |
| `--clip` | `-c` | Copy the password to the clipboard with a 30-second auto-clear timer. |
| `--show` | `-s` | Display the plaintext password on screen. Without `--show` or `--clip`, the password is masked. |
| `--json` | `-j` | Print a JSON payload to stdout (name, username, password, url, comments, category, tags, timestamps, TOTP secret, favorite flags). Takes precedence over table display. |

### `scm add NAME`

Add a new credential.

| Argument/Option | Short | Description |
|---|---|---|
| `NAME` | — | Unique credential name (required). |
| `--username TEXT` | `-u` | Username/login. Prompted if omitted. |
| `--password TEXT` | `-p` | Plaintext password. If omitted and `--generate` is not set, prompts securely. |
| `--generate` | `-g` | Generate a 20-character random password and print it (overrides `--password`). |
| `--url TEXT` | — | Associated URL (default empty). |
| `--comments TEXT` | — | Notes/comments (default empty). |
| `--category TEXT` | — | Category (default `login`; examples: `login`, `api_key`, `server`, `secure_note`). |
| `--tags TEXT` | `-t` | Comma-separated tags, e.g. `work,aws,prod`. |
| `--totp TEXT` | — | Base32 TOTP secret or `otpauth://` URI. Validated on input. |

### `scm totp NAME`

Display the current TOTP code for a credential.

| Argument/Option | Short | Description |
|---|---|---|
| `NAME` | — | Credential name containing a TOTP secret (required). |
| `--clip` | `-c` | Copy the current code to the clipboard for the remaining validity window. |

Exits non-zero if the secret is missing or has no TOTP configured.

### `scm health`

Run a password-health audit on the unlocked vault.

| Option | Short | Description |
|---|---|---|
| `--breaches` | `-b` | Also check passwords against HaveIBeenPwned using k-anonymity (network request; 5-character SHA-1 prefix only). |

The report includes overall score, total credentials, weak password count, reused password groups, stale count (>365 days), and — when requested — breached count, plus detail tables for weak and reused passwords.

### `scm server start`

Start the SCM FastAPI server with Uvicorn. On startup it creates/loads the enrollment token and prints the enrollment URL and token.

| Option | Short | Default | Description |
|---|---|---|---|
| `--host TEXT` | `-h` | `127.0.0.1` | Bind host address. |
| `--port INTEGER` | `-p` | `8080` | Bind port. |
| `--prefix TEXT` | — | empty | URL prefix/subpath including the leading slash (e.g. `/password`). Trailing slashes are stripped and the leading slash is required. Routes are mounted at root and the prefix. |
| `--reload` | — | off | Enable Uvicorn auto-reload (development only). |

### `scm server devices list`

List all enrolled client devices with device ID, name, fingerprint, status (`PENDING`/`APPROVED`/`REVOKED`), client IP, enrolled time, and approved/updated time. No options.

### `scm server devices approve FINGERPRINT_OR_ID`

Approve a device by exact device ID (`dev-...`) or SHA-256 fingerprint. Exits non-zero if not found. Approval takes effect on the next server request.

### `scm server devices revoke FINGERPRINT_OR_ID`

Revoke a device by exact device ID or fingerprint. Exits non-zero if not found. Revoked devices receive `404 Service unavailable` and cannot pass `/api/v1/devices/status`.

### `scm server devices token`

Show or rotate the server enrollment secret stored in `devices.json`.

| Option | Description |
|---|---|
| `--show` | Display the current enrollment token and `/enroll?secret=...` path. This is also the default when neither flag is supplied. |
| `--rotate` | Generate and store a new enrollment token, then display it. Existing approved devices are unaffected. |

If both flags are passed, `--rotate` wins because it is checked first.

## Desktop launch flags (`SimpleCredentialManagerUi.py` / `scm-gui`)

| Flag | Description |
|---|---|
| `--remote URL` | Use the remote SCM server backend at `URL` (for example `https://host:8080` or `https://host/password`). |
| `--palette` | Launch directly into the floating command palette (modern UI). |
| `--tray` | Start minimized to the system tray (modern UI). |
| `--classic`, `--tkinter` | Force the classic Tkinter UI. |
| `--modern` | Force the modern PySide6 UI. |

If no explicit flag selects a UI, the saved UI preference (`modern` or `classic`) is used; default is `modern`. `--remote`, `--palette`, and `--tray` imply modern UI.

## Notes and shell behavior

### Version and MCP commands

- `scm version [--check]` — display the installed SCM version and optionally check GitHub Releases for a newer version.
- `scm mcp enroll --server <URL> --secret <TOKEN> [--name <NAME>] [--config <PATH>]` — generate a local X25519 keypair, enroll as a pending AI-agent device, pin the server fingerprint, and print the approval command.
- `scm mcp bridge --server <URL> [--config <PATH>]` — run a stdio MCP JSON-RPC bridge forwarding to `POST /mcp` over v2 X25519 E2E encryption using `SCM_MASTER_PASSWORD`. Locks the session on exit. See the [MCP Server Guide](../mcp-server.md).

## Notes

- Passwords entered interactively are hidden where the terminal supports it.
- `get --json` prints the secret payload (including the plaintext password and TOTP secret) to stdout. Output goes through Rich's console, so markup-like brackets in a value can be interpreted as console markup; avoid relying on byte-exact JSON for arbitrary bracket-heavy values. For programmatic access, use the [Server API](server-api.md).
- The modern CLI does not implement export, import, bulk insert, or master-password change; use `scm interactive` / `--legacy` or the classic UI.
- The CLI does not accept a `--vault` path option; vault paths are fixed under your home directory (see [Getting Started](../getting-started.md#where-your-files-live)).
