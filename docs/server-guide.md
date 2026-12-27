# Server Guide

SCM Server Mode runs a FastAPI service and web dashboard backed by the same encrypted SQLite vault used by the desktop app. It is designed for self-hosting behind a reverse proxy, with explicit device enrollment and local host-side approval before any client can attempt to unlock the vault.

## What Server Mode provides

- Web dashboard at `/` and enrollment page at `/enroll`.
- REST API under `/api/v1/` (see the [Server API Reference](reference/server-api.md)).
- Device registry (`devices.json`) supporting multi-user single-use enrollment tokens (`scm server devices token --generate`, 2h TTL, SHA-256 tombstones with opaque `ENR-XXXXXX` rejection codes) and per-device `PENDING` / `APPROVED` / `REVOKED` status.
- Device gatekeeper: every protected endpoint requires an approved device credential; missing, unknown, pending, or revoked devices receive `404 {"detail":"Service unavailable"}`.
- Transport encryption: desktop, CLI, browser (using offline vendored `@noble` crypto — zero CDN), and MCP clients use **v2 X25519 bidirectional E2E** AES-256-GCM encryption with server key pinning, replay protection, and device-bound session tokens (`_scm_session_token` / `X-Session-Envelope`). Legacy v1 request-only encryption remains for backwards compatibility; TLS is still strongly recommended in production.
- Lazy on-demand secret loading: `GET /api/v1/secrets` returns metadata only by default (passwords and TOTP seeds are fetched strictly when a user clicks Show/Copy).
- Bundled read-only MCP server: `POST /mcp` exposes only secrets tagged `mcp-allowed` to approved AI-agent devices via `scm mcp enroll` and `scm mcp bridge` (see the [MCP Server Guide](mcp-server.md)).
- Session management: successful master-password unlock issues a session token bound to the device. Sessions are in-memory with a 60-second idle timeout reset by active user requests (`/api/v1/auth/ping` while active, `/api/v1/auth/status` when idle). When no active sessions remain, the vault locks and derived key material is cleared; `/api/v1/auth/lock` locks immediately.

## Run the server

You can run SCM Server Mode **directly on a machine (no Docker required)** or inside Docker Compose.

### Option 1: Directly on a machine (no Docker)

#### A. One-click launcher scripts (easiest)

From the repository root, run the server launcher for your OS. It creates/uses a virtual environment (on macOS/Linux), installs the server dependencies from `container/requirements-server.txt`, and starts the server:

- **Windows:**
  ```bat
  scripts\launchers\SimpleCredentialManagerServer.bat
  ```
- **macOS / Linux:**
  ```bash
  chmod +x scripts/launchers/SimpleCredentialManagerServer.sh
  ./scripts/launchers/SimpleCredentialManagerServer.sh
  ```

Both launchers default to `127.0.0.1:8080` and honor `SCM_HOST`, `SCM_PORT`, and `SCM_PREFIX` environment variables:

```bash
# macOS / Linux example (listen on LAN behind a reverse proxy subpath)
SCM_HOST=0.0.0.0 SCM_PORT=8080 SCM_PREFIX=/password ./scripts/launchers/SimpleCredentialManagerServer.sh
```

```powershell
# Windows PowerShell example
$env:SCM_HOST = "0.0.0.0"
$env:SCM_PORT = "8443"
.\scripts\launchers\SimpleCredentialManagerServer.bat
```

Any extra arguments passed to the launcher are forwarded straight to `scm server start` (for example `--reload` during development).

#### B. Direct CLI / Python

Prerequisite: **Python 3.9+** and `pip`.

```bash
# Minimal server dependencies (no PySide6/GUI needed on a headless host)
python -m pip install -r container/requirements-server.txt

# Start the server
python SimpleCredentialManagerCli.py server start --host 127.0.0.1 --port 8080

# Or, if installed with `pip install -e .`:
scm server start --host 127.0.0.1 --port 8080
```

Options:

| Option | Default | Purpose |
|---|---|---|
| `--host`, `-h` | `127.0.0.1` | Bind address. Use `0.0.0.0` to listen on all interfaces. |
| `--port`, `-p` | `8080` | Listen port. |
| `--prefix` | empty | URL subpath including the leading slash, for example `/password`. Trailing slashes are stripped. Routes are mounted at both root and the prefix, and `root_path` is set for docs/assets. |
| `--reload` | off | Uvicorn auto-reload for development only. |

On startup the server prints the enrollment URL and the current enrollment token. Keep this output private.

#### C. Standalone binary

If you built standalone binaries with `scripts/local-builder/` (or downloaded a release archive), you can run Server Mode without Python installed:

```bash
# Linux / macOS
./dist/SimpleCredentialManager-CLI server start --host 127.0.0.1 --port 8080

# Windows
.\dist\SimpleCredentialManager-CLI.exe server start --host 127.0.0.1 --port 8080
```

#### D. Keep running in the background (Linux `systemd` example)

For a persistent headless Linux host, create `/etc/systemd/system/scm-server.service` (adjust user and paths):

```ini
[Unit]
Description=Simple Credential Manager Server
After=network.target

[Service]
Type=simple
User=scm
WorkingDirectory=/opt/SimpleCredentialManager
ExecStart=/opt/SimpleCredentialManager/.venv/bin/python SimpleCredentialManagerCli.py server start --host 127.0.0.1 --port 8080
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then enable and start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now scm-server
sudo journalctl -u scm-server -f
```

> Make sure you initialize the vault as the same service user (`sudo -u scm ... scm list`) before enrolling devices. On Windows, you can run `scripts\launchers\SimpleCredentialManagerServer.bat` via Task Scheduler at startup.

### Option 2: Docker Compose

```bash
docker compose -f container/docker-compose.yml up -d --build
```

Compose behavior in this repository:

- Builds `container/Dockerfile` from the repository root and tags `simplecredentialmanager:latest`.
- Publishes host port `8080` to container port `8080`.
- Runs as non-root UID `10001` (`scm`) with `/usr/local/bin/scm` pointing at `SimpleCredentialManagerCli.py`.
- Entrypoint is `scm server start`; the default `CMD` passes `--host 0.0.0.0 --port 8080`.
- Healthcheck: `curl -f http://localhost:8080/healthz` every 30 seconds.
- Volumes:
  - `scm-vault-data` → `/home/scm/.simpleCredentialManager` (vault DB and legacy/backup files)
  - `scm-vault-config` → `/home/scm/.config/.simpleCredentialManager` (metadata, audit log, `devices.json`, `remote_client.json`)

> **Environment variable caveat:** The Dockerfile defines `SCM_HOST`, `SCM_PORT`, and `SCM_PREFIX`, and Compose sets `SCM_HOST`/`SCM_PORT`, but the current entrypoint **does not read these variables**. They do not change the bind address, port, or prefix. To change server arguments, override Compose `command:` (which supplies arguments after the entrypoint), or change the host port mapping. For a subpath:

```yaml
services:
  scm:
    command: ["--host", "0.0.0.0", "--port", "8080", "--prefix", "/password"]
```

For example, to publish on host port 8443 while keeping the container on 8080, change `ports:` to `"8443:8080"`. The healthcheck still probes port 8080 inside the container.

### Initialize the vault before enrolling devices

Enrollment endpoints check that the vault is initialized and return `503` with `Vault is not initialized. Please set up the master password on the server first.` if it is not. The server does not create the master password itself.

For a local/CLI server, any `scm` command that needs the vault will prompt for initial master-password creation. For example:

```bash
scm list
```

For Docker, run the setup command inside the container so the vault is written to the persistent volume:

```bash
# Prompts to create the master password, then authenticates and lists the empty vault
docker compose -f container/docker-compose.yml exec scm scm list

# Or use the full legacy menu (bulk insert, import, etc.)
docker compose -f container/docker-compose.yml exec scm scm interactive
```

The vault data and metadata then live in the mounted volumes and survive container rebuilds.

## Device lifecycle

> **Looking for a step-by-step walkthrough?** See the dedicated **[Device Registration Guide](device-registration.md)** for beginner-friendly browser and desktop enrollment steps, fingerprint verification, a Native vs. Docker command table, and troubleshooting.

### 1. Get the enrollment secret

The secret is generated automatically on first use and stored in `devices.json`. Display or rotate it on the server host (or inside the container):

```bash
scm server devices token --generate
scm server devices token --rotate
```

`--show` is the default behavior when neither flag is given. Rotating invalidates the old secret for new enrollments; already-enrolled devices keep working.

### 2. Enroll a web browser

1. Open the server root URL (for example `http://server:8080/` or `https://gateway.example/password/`).
2. Enter the enrollment secret (or open `/enroll?secret=<token>` directly), choose a device name, and submit.
3. The browser shows the full device fingerprint and device ID and polls `/api/v1/devices/status` every 2.5 seconds until approval.
4. Approve the device on the server host:

   ```bash
   scm server devices list
   scm server devices approve <fingerprint_or_id>
   ```

5. The browser detects approval and switches to the unlock screen.

The browser stores the device token, device ID, name, and fingerprint in `localStorage`; the session token is kept in `sessionStorage`. A **Forget this device** action clears these values and requires re-enrollment.

### 3. Enroll a desktop client

```bash
python SimpleCredentialManagerUi.py --remote https://gateway.example/password
```

On first launch the remote auth dialog asks for:

1. **Enrollment secret** — paste the token or the full `/enroll?secret=...` URL.
2. **Device name** — a friendly name shown to the server administrator.

After registration, the dialog shows the device fingerprint, device ID, the exact approve command, and polls approval about every 2 seconds. You can copy the fingerprint or click **Check Approval**. **Re-register Device** restarts enrollment if needed. Once approved, the dialog transitions to the master-password unlock screen.

The desktop client saves `server_url`, `device_id`, `device_token`, `fingerprint`, and `device_name` in `~/.config/.simpleCredentialManager/remote_client.json` (mode `0600` on POSIX). It does not store the master password or cache vault secrets to disk.

To re-enroll a revoked or forgotten desktop client, enter the enrollment secret again when prompted and approve the new pending registration on the server host.

### 4. Manage devices

```bash
scm server devices list
scm server devices approve <fingerprint_or_id>
scm server devices revoke <fingerprint_or_id>
```

`<fingerprint_or_id>` accepts either the full fingerprint or the `dev-...` device ID. Device records include `device_id`, `device_name`, `client_ip`, `fingerprint` (SHA-256 of the device token), `status`, `created_at`, and `updated_at`. The raw device token is returned only once to the enrolling client and is not stored in `devices.json`.

`list`, `approve`, `revoke`, and `token` operate directly on the config volume/file. If you run them inside the Docker container, use:

```bash
docker compose -f container/docker-compose.yml exec scm scm server devices list
docker compose -f container/docker-compose.yml exec scm scm server devices approve <fingerprint_or_id>
```

Changes take effect on the next request; no server restart is needed.

### Revocation and pending status behavior

- Approved device: `GET /api/v1/devices/status` returns `{"approved": true}`.
- Pending device: returns `{"approved": false, "status": "PENDING", "device_id": ..., "device_name": ..., "fingerprint": ...}`.
- Missing, unknown, revoked, or unapproved-but-not-pending token: `404 {"detail":"Service unavailable"}`.
- Any protected route without an approved token: `404 {"detail":"Service unavailable"}`.

Exempt paths that do not require a device token: `/`, `/healthz`, `/style.css`, `/app.js`, `/favicon.ico`, `/enroll`, `/api/v1/devices/enroll`, `/api/v1/devices/status`, `/docs`, `/openapi.json`, and `/static/...`. Exempting `/docs` and `/openapi.json` reveals API schema documentation publicly; do not expose the service to untrusted networks without a reverse proxy or network controls.

## Server logs

The server logs security-relevant device activity at `WARNING` level through the standard Python logger (visible in Uvicorn console output and `docker compose logs`):

- **Pending enrollment:** device ID, device name, fingerprint, client IP, and the exact `scm server devices approve ...` hint.
- **Missing device token:** method, path, client IP, and enrollment guidance.
- **Unapproved/revoked token:** method, path, client IP, device ID, status, fingerprint, and approve hint when the token matches a known device; otherwise a generic rejection message.

Raw device tokens and enrollment secrets are never logged. Use the logs to find a pending fingerprint or diagnose a client that has not been approved:

```bash
docker compose -f container/docker-compose.yml logs -f scm
```

## Reverse proxy and subpath hosting

Run SCM with `--prefix /password` and configure your reverse proxy to forward the subpath. The server also honors an `X-Forwarded-Prefix` request header when it matches the incoming path, stripping the prefix for routing and the gatekeeper.

Example Nginx location (TLS terminated at Nginx):

```nginx
location /password/ {
    proxy_pass http://127.0.0.1:8080/password/;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Prefix /password;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Then launch with:

```bash
scm server start --host 127.0.0.1 --port 8080 --prefix /password
```

Always use HTTPS in untrusted networks. The transport encryption layer protects request payloads from casual inspection, but it is not a replacement for TLS: the device token and session token travel in headers, and any plaintext fallback (for example a browser without WebCrypto) must be protected by TLS.

## Backups and operations

Persistent data to back up while the server is stopped or the vault is locked:

- `scm-vault-data` volume: `vault.scmdb` (plus `-wal`/`-shm` if present), legacy `.backup` files.
- `scm-vault-config` volume: `.simpleCredentialManager.metadata` (required to unlock the vault), `devices.json`, `.simpleCredentialManager.audit.log`.

Docker examples (read-only backup directories on the host):

```bash
docker run --rm -v scm-vault-data:/data:ro -v "$PWD/backup:/backup" alpine \
  tar czf /backup/scm-vault-data.tgz -C /data .
docker run --rm -v scm-vault-config:/data:ro -v "$PWD/backup:/backup" alpine \
  tar czf /backup/scm-vault-config.tgz -C /data .
```

Restore only while the server is stopped. Without the matching metadata file the SQLite vault cannot be decrypted.

Notes:

- The server uses in-memory session state; restarting the server locks the vault and requires clients to unlock again (devices remain enrolled).
- The enrollment token, device registry, and audit log live in the config volume and persist across restarts.
- Do not copy `devices.json` or `remote_client.json` into shared/public storage: `devices.json` contains the enrollment secret and device fingerprints, while `remote_client.json` contains the device token. Treat `remote_client.json` and browser `localStorage` as credentials.
- Logs include client IPs and fingerprints; review log retention according to your privacy requirements.

## Security hardening checklist

- Put the server behind TLS and restrict access with firewall, VPN, or reverse-proxy allowlists where possible.
- Change the default bind only when needed; use `--host 127.0.0.1` behind a local proxy.
- Initialize the vault before exposing the server, and use a strong master password.
- Rotate the enrollment token after onboarding (`scm server devices token --rotate`).
- Revoke lost devices promptly and review `scm server devices list` and server logs.
- Back up both volumes while locked/stopped and store backups encrypted.
- Remember that `vault.scmdb` holds all secrets in encrypted form and `.metadata` holds the verifier/salt; protect the server host accordingly.

For endpoint details, see the [Server API Reference](reference/server-api.md). For AI-agent access over the bundled `POST /mcp` endpoint (`mcp-allowed` read-only tools + `scm mcp enroll`/`bridge`), see the [MCP Server Guide](mcp-server.md). For security internals and limitations, see [Security Model](security.md).
