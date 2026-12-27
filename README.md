# Simple Credential Manager (SCM)

[![GitHub Pages](https://img.shields.io/badge/Live_Site-GitHub_Pages-10b981?style=for-the-badge&logo=github)](https://abhishekraha.github.io/SimpleCredentialManager/)
[![License: MIT](https://img.shields.io/badge/License-MIT-06b6d4?style=for-the-badge)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-38bdf8?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Self-Hosted](https://img.shields.io/badge/Storage-Local_or_Self--Hosted-34d399?style=for-the-badge)](docs/README.md)

> **Live site & documentation:** [https://abhishekraha.github.io/SimpleCredentialManager/](https://abhishekraha.github.io/SimpleCredentialManager/)
> **Author:** [Abhishek Raha](https://abhishekraha.github.io/AbhishekRaha)

Simple Credential Manager is an open-source, local-first credential vault and RFC 6238 TOTP authenticator with desktop, CLI, and self-hosted web interfaces. Your vault stays on your machine unless you deliberately enable Server Mode; there is no vendor cloud account and no telemetry.

## What you get

- **Modern desktop app (PySide6):** three-pane vault manager, dark/light themes, live search, categories/tags/favorites, password health checks, HIBP k-anonymity audits, TOTP countdown widget, and click-to-copy.
- **Multiple desktop surfaces:** full workstation window, floating command palette (`Ctrl+Shift+Space`), and system-tray popover. A remote backend can be selected from the tray or launched with `--remote`.
- **Modern CLI (Typer + Rich):** list, retrieve, add, generate, TOTP, password health, `scm version --check`, plus server, device, and MCP administration. A legacy interactive CLI remains available with `--legacy`.
- **Self-hosted Server Mode:** FastAPI server, web dashboard, persistent SQLite vault, device enrollment and explicit host-side approval, v2 X25519 bidirectional E2E transport encryption, and a Docker Compose deployment.
- **Bundled MCP Server (AI agents):** zero-dependency read-only `POST /mcp` endpoint inside Server Mode with `scm mcp enroll` and `scm mcp bridge`, strictly scoped to secrets tagged `mcp-allowed` over the same device handshake and E2E encryption.
- **Legacy interfaces:** the classic Tkinter UI (`--classic`/`--tkinter`) and legacy CLI (`--legacy` or `scm interactive`) still provide bulk CSV insert, CSV/encrypted backup export/import, and master-password change.

## Security model at a glance

| Area | Runtime behavior |
|---|---|
| Master-password KDF | **Scrypt** with `N=16384` (2¹⁴), `r=8`, `p=1`, producing 64 bytes: the first 32 bytes are the password verifier and the last 32 bytes become the vault key. |
| Vault encryption | Row fields are encrypted with **Fernet** (AES-128-CBC + HMAC-SHA256) using the derived vault key and a 16-byte random salt stored in `.metadata`. |
| Storage | Encrypted SQLite database `~/.simpleCredentialManager/vault.scmdb` in WAL mode; deterministic HMAC-SHA256 blind indexes support exact-name lookups. Metadata and audit logs live under `~/.config/.simpleCredentialManager/`. |
| Session hygiene | The vault loads decrypted records into memory while unlocked. Locking clears the derived key and in-memory records. The modern desktop window locks after 60 seconds of inactivity; Server Mode sessions expire after 60 seconds without a validated request and lock the vault when no sessions remain. |
| Lockout | 3 failed master-password attempts start an exponential backoff from 30 seconds up to 900 seconds, persisted in metadata. |
| Wipe | Destructive reset requires typing `WIPE`; it removes the SQLite DB (including WAL/SHM), metadata, legacy files, and `.backup` files. |
| Clipboard | Copied secrets are scheduled for automatic clearing after 30 seconds if the clipboard still contains the same value. Windows, macOS, and Linux receive platform privacy hints where available. |
| Server transport | **v2 X25519 bidirectional E2E** (AES-256-GCM) on desktop, CLI, and browser (offline vendored `@noble` crypto), with pinned server keys, replay protection, and device-bound session tokens. Secrets load **lazily on demand** (no optimistic prefetch). Unapproved or revoked devices receive `404 {"detail":"Service unavailable"}`. |

> **Implementation note:** the codebase contains optional Argon2id and envelope-key helper functions, but they are not wired into the active authentication, vault-encryption, or master-password-change paths. The active flow is the v4 Scrypt split-material model described above. See [docs/security.md](docs/security.md) for the full model and limitations.

## Choose your mode

### 1. Local desktop and CLI

Runs entirely on your workstation. Credentials stay in your local SQLite vault; network access is only used for the optional GitHub release check and optional HaveIBeenPwned breach audit.

```bash
# Modern desktop UI
python SimpleCredentialManagerUi.py

# Modern CLI (interactive menu when no subcommand is given)
python SimpleCredentialManagerCli.py
scm list
scm get github-token --clip
scm totp aws-root --clip
scm health --breaches

# Other desktop surfaces
python SimpleCredentialManagerUi.py --palette
python SimpleCredentialManagerUi.py --tray

# Legacy interfaces
python SimpleCredentialManagerUi.py --classic
python SimpleCredentialManagerCli.py --legacy
```

### 2. Remote desktop client → SCM Server

Connect the desktop client to a server you run yourself:

```bash
python SimpleCredentialManagerUi.py --remote https://your-server:8080
```

On first connection the client asks for the enrollment secret from the server host, registers a device, displays the device fingerprint, and waits for approval. While the device is `PENDING`, the client polls `/api/v1/devices/status` and shows a pending screen. After the administrator approves the device locally on the server host, the client proceeds to master-password unlock.

The web dashboard uses the same flow at its `/enroll` page (also reachable via `/enroll?secret=<token>`).

### 3. Self-hosted server and web dashboard

Run SCM Server Mode **directly on a machine (no Docker required)** or with Docker Compose.

#### Run directly on a machine (no Docker)

Using the launcher scripts (installs minimal server dependencies from `container/requirements-server.txt` and starts the server):

```bash
# macOS / Linux
./scripts/launchers/SimpleCredentialManagerServer.sh

# Windows
scripts\launchers\SimpleCredentialManagerServer.bat
```

Or directly via Python / CLI:

```bash
# Install minimal server dependencies (no PySide6 needed on a headless server)
python -m pip install -r container/requirements-server.txt
# Or with uv:
uv venv && uv pip install -r container/requirements-server.txt

# Start the server
python SimpleCredentialManagerCli.py server start --host 127.0.0.1 --port 8080

# Or with a reverse-proxy subpath (if `scm` is installed via `pip install -e .` or `uv pip install -e .`):
scm server start --host 127.0.0.1 --port 8080 --prefix /password
```

Both launcher scripts default to `127.0.0.1:8080` and honor `SCM_HOST`, `SCM_PORT`, and `SCM_PREFIX`. See the [Server Guide](docs/server-guide.md) for standalone binary and Linux `systemd` background-service examples.

#### Run with Docker Compose

```bash
docker compose -f container/docker-compose.yml up -d --build
```

Docker notes:

- The image runs as non-root UID `10001` and persists `/home/scm/.simpleCredentialManager` (`scm-vault-data`) and `/home/scm/.config/.simpleCredentialManager` (`scm-vault-config`).
- The container entrypoint is `scm server start`; the default command passes `--host 0.0.0.0 --port 8080`. The `SCM_HOST`, `SCM_PORT`, and `SCM_PREFIX` environment variables are **not** consumed by the entrypoint. Override with Compose `command:` (the arguments after the entrypoint) or change the host port mapping.
- The server vault must be initialized before enrollment works (otherwise `/enroll` and enrollment return `503`). Initialize/set up the vault inside the container:

  ```bash
  docker compose -f container/docker-compose.yml exec scm scm list
  # or use the full legacy menu: docker compose -f container/docker-compose.yml exec scm scm interactive
  ```

## Device Registration (Server Mode)

Every browser or desktop client connecting to Server Mode must be **enrolled** and **approved** on the server host before it can reach the master-password unlock screen.

1. **Initialize the vault on the server host** (skip if already done):
   `python SimpleCredentialManagerCli.py list` (Docker: `docker compose -f container/docker-compose.yml exec scm scm list`).
2. **Get the enrollment secret** from the server startup banner or run:
   `scm server devices token --generate` (Docker: `docker compose -f container/docker-compose.yml exec scm scm server devices token --generate`).
3. **Register your client:**
   - **Web browser:** Open `http://<server-host>:8080/` (or `/enroll?secret=<token>`), enter the secret and a friendly device name, and leave the **Pending Approval** tab open.
   - **Desktop app:** Run `python SimpleCredentialManagerUi.py --remote https://<server-host>:8080` (or right-click the tray icon → **Switch Backend...**), paste the secret or full `/enroll?secret=...` URL, and enter a device name.
4. **Verify the fingerprint and approve on the server host:**
   ```bash
   scm server devices list
   scm server devices approve <fingerprint_or_id>
   ```
   *(Docker: prefix commands with `docker compose -f container/docker-compose.yml exec scm`.)*
5. **Unlock:** The client detects approval within a few seconds and switches to the master-password prompt.

Manage devices anytime with `scm server devices revoke <fingerprint_or_id>` and `scm server devices token --rotate`.

See the dedicated **[Device Registration Guide](docs/device-registration.md)** for full step-by-step instructions, status meanings, Native vs. Docker command tables, and troubleshooting.

The server logs pending enrollments and rejected device attempts (method, path, client IP, device status/fingerprint, and approval hint) as warnings. Raw device tokens and enrollment secrets are never logged.

See the [Server Guide](docs/server-guide.md) for reverse-proxy setup, Docker operations, persistent volumes, backups, and device lifecycle details.

## MCP Server (AI Agents)

SCM bundles a read-only **Model Context Protocol (MCP)** endpoint at `POST /mcp` inside Server Mode, protected by the same device approval gatekeeper and **v2 X25519 bidirectional E2E encryption**.

- **Strictly tag-scoped:** Only secrets tagged **`mcp-allowed`** are exposed (`list_secrets` metadata-only, `get_secret`, and `get_totp` code-only without raw TOTP seeds).
- **Same device handshake:** Enroll an agent machine with `scm mcp enroll`, approve its fingerprint on the server host, and bridge any stdio MCP client with `scm mcp bridge`:

```bash
scm mcp enroll --server https://scm.example.com --secret <TOKEN> --name "AI-Agent"
# Approve on server host: scm server devices approve <fingerprint>
SCM_MASTER_PASSWORD="<password>" scm mcp bridge --server https://scm.example.com
```

See the dedicated **[MCP Server Guide](docs/mcp-server.md)** for full setup, Claude Desktop / Cursor JSON config examples, `uv` usage, and revocation.

## Quickstart from source

**Fastest option — let an AI agent set it up for you:** paste this prompt into your AI coding agent (Claude Code, Gemini, Codex, Cursor, etc.):

```text
Follow https://raw.githubusercontent.com/abhishekraha/SimpleCredentialManager/master/AGENT_SETUP.md to set up SCM for me.
```

See [AGENT_SETUP.md](AGENT_SETUP.md) for the exact interactive flow and safety rules (it never asks for your master password in chat).

Or set it up manually (prerequisite: **Python 3.9+** with `pip`, or **[uv](https://docs.astral.sh/uv/)**):

```bash
git clone https://github.com/abhishekraha/SimpleCredentialManager.git
cd SimpleCredentialManager

# Using python + pip:
python -m pip install -r requirements.txt

# Or using uv (faster, auto-manages .venv):
uv venv && uv pip install -r requirements.txt

# Launch the modern desktop UI
python SimpleCredentialManagerUi.py
# Or with uv: uv run SimpleCredentialManagerUi.py

# Or launch the modern CLI
python SimpleCredentialManagerCli.py list
# Or with uv: uv run SimpleCredentialManagerCli.py list
```

First launch asks you to create a master password. On first successful authentication, the legacy flat-file vault is automatically migrated to `vault.scmdb`; the active `.metadata` file is kept (no duplicate `.metadata.backup` is created), and `.simpleCredentialManager.secret` is renamed to `.simpleCredentialManager.secret.backup`.

Desktop launchers for Windows/Linux/macOS live in `scripts/launchers/`. Standalone binary builders live in `scripts/local-builder/`.

## Documentation

Start at the **[Documentation Portal](docs/README.md)**:

- [Getting Started](docs/getting-started.md) — install, first run, vault locations, and migration.
- [User Guide](docs/user-guide.md) — desktop surfaces, CLI workflows, TOTP, health checks, backups, and wipe/lockout.
- [Server Guide](docs/server-guide.md) — Server Mode (native & Docker), reverse proxies, logging, and backups.
- [Device Registration Guide](docs/device-registration.md) — step-by-step browser & desktop enrollment, fingerprint verification, approval, and revocation.
- [Security Model](docs/security.md) — active cryptography, memory/clipboard handling, server defenses, and known limitations.
- [Troubleshooting](docs/troubleshooting.md) — common setup, enrollment, Docker, lockout, and migration fixes.
- [CLI Reference](docs/reference/cli.md) — every modern command and option, plus desktop launch flags.
- [Server API Reference](docs/reference/server-api.md) — routes, headers, status codes, encrypted payload format, and device status semantics.
- [Architecture Deep Dive (Internal)](docs/ARCHITECTURE_DEEP_DIVE.md) and [Internal Docs Index](docs/internal/README.md) — maintainer-facing details and archived plans/specs.
- [Changelog](CHANGELOG.md)

## License

MIT License — see [LICENSE](LICENSE). Created and maintained by [Abhishek Raha](https://abhishekraha.github.io/AbhishekRaha).
