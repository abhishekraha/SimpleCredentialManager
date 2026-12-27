# Device Registration Guide

When you run Simple Credential Manager (SCM) in **Server Mode**, every browser or desktop app that connects to it must be **enrolled** and then **approved** by you on the server machine. This prevents unknown devices from even reaching the master-password screen.

## How it works (at a glance)

```mermaid
flowchart LR
    A["1. Server Host\nInitialize vault & get\nenrollment secret"] --> B["2. Client Device\nOpen /enroll or launch\ndesktop --remote"]
    B --> C["3. Pending Approval\nClient shows a unique\nfingerprint"]
    C --> D["4. Server Host\nVerify fingerprint &\nrun approve command"]
    D --> E["5. Ready to Unlock\nClient enters master\npassword"]
```

No server restart is needed when approving or revoking devices — changes take effect immediately on the next request.

---

## Before you start

Make sure both of these are done on the **server host**:

1. **The vault has a master password.** Enrollment returns `503 Vault is not initialized` if you skip this step.

   | Running natively (no Docker) | Running in Docker |
   |---|---|
   | `python SimpleCredentialManagerCli.py list` | `docker compose -f container/docker-compose.yml exec scm scm list` |

   Follow the prompts to create your master password. (If `scm` is installed via `pip install -e .`, you can use `scm list` directly.)

2. **The server is running** and reachable from your client device. See [Server Guide](server-guide.md#run-the-server) for native and Docker startup options.

---

## Step 1: Generate an enrollment token (Server Host)

Generate a unique, **single-use** enrollment token (valid for 2 hours). Multiple users or devices can each receive their own token concurrently without invalidating each other's tokens. Used or expired tokens are tracked as SHA-256 tombstones (24h) and return an opaque `ENR-XXXXXX` reference code on rejection so admins can diagnose root cause in server logs without leaking token state.

```bash
# Native (no Docker)
python SimpleCredentialManagerCli.py server devices token --generate
# (or: scm server devices token --generate)

# Docker
docker compose -f container/docker-compose.yml exec scm scm server devices token --generate
```

> **Tip:** Keep enrollment tokens private. You can also clear/rotate all pending tokens anytime with:
> ```bash
> scm server devices token --rotate
> ```
> Rotating or generating enrollment tokens does **not** disconnect already-approved devices.

---

## Step 2: Register your device (Client)

Follow the section for the client you are setting up.

### Option A — Web Browser

1. Open your server URL in a browser, for example:
   - Local machine: `http://127.0.0.1:8080/`
   - Reverse proxy with subpath: `https://server.example.com/password/`
   - One-click link from the server banner: `https://server.example.com/enroll?secret=<your-token>`
2. If you did not use the `?secret=` link, enter your **enrollment secret**.
3. Give the device a **friendly name** (for example, `Alice Laptop Chrome` or `Work Desktop Firefox`) so you can recognize it during approval.
4. Click submit to register the device.
5. Your browser now displays:
   - Status: **Pending Approval**
   - Your unique **Device Fingerprint** (and `dev-...` **Device ID**)
   - The browser automatically checks for approval every ~2.5 seconds — leave this tab open.
6. Jump to **[Step 3: Approve the device](#step-3-approve-the-device-server-host)**.

> **Where browser data is stored:** The browser keeps the device token, ID, name, and fingerprint in `localStorage`. The unlock session token is kept in `sessionStorage` and clears when you close the tab. Use **Forget this device** in the web UI if you ever want to unlink the browser and re-enroll.

### Option B — Desktop App (`--remote`)

1. Start the desktop client pointing at your server:

   ```bash
   python SimpleCredentialManagerUi.py --remote https://server.example.com
   # Or with a subpath:
   python SimpleCredentialManagerUi.py --remote https://server.example.com/password
   ```

   *(Already running the desktop app? Right-click the system tray icon → **Switch Backend...** → choose **Remote Server**, enter the server URL, and save.)*

2. In the remote connection dialog, enter:
   - **Enrollment secret** — you can paste either the raw secret token **or** the full `/enroll?secret=...` URL (the dialog extracts the token automatically).
   - **Device name** — a recognizable name for this computer.
3. Submit to register. The dialog displays:
   - Your **Device Fingerprint** (with a Copy button)
   - Your **Device ID** (`dev-...`)
   - The exact `approve` command to run on the server host
4. The dialog automatically checks for approval every ~2 seconds. You can also click **Check Approval** manually, or **Re-register Device** to start over.
5. Jump to **[Step 3: Approve the device](#step-3-approve-the-device-server-host)**.

> **Where desktop data is stored:** The client saves `server_url`, `device_id`, `device_token`, `fingerprint`, and `device_name` in `~/.config/.simpleCredentialManager/remote_client.json` (`0600` on macOS/Linux). It never stores your master password or caches vault secrets on disk.

---

## Step 3: Approve the device (Server Host)

On the **server host**, list pending devices and confirm the **name** and **fingerprint** match what you see on your client screen:

```bash
# Native (no Docker)
python SimpleCredentialManagerCli.py server devices list

# Docker
docker compose -f container/docker-compose.yml exec scm scm server devices list
```

Then approve the device using either its **Device ID** (`dev-...`) or its full **Fingerprint**:

```bash
# Native (no Docker)
python SimpleCredentialManagerCli.py server devices approve <fingerprint_or_id>

# Docker
docker compose -f container/docker-compose.yml exec scm scm server devices approve <fingerprint_or_id>
```

Within a couple of seconds, your browser or desktop client will detect the approval and switch automatically to the **Master Password** unlock screen. Enter your master password to open your vault.

> **Tip:** Pending enrollments and approval hints are also printed directly in the server's `WARNING` logs (console output or `docker compose logs -f scm`).

---

## Managing registered devices

| Task | Native (no Docker) | Docker Compose |
|---|---|---|
| Show enrollment secret | `scm server devices token --generate` | `docker compose -f container/docker-compose.yml exec scm scm server devices token --generate` |
| Rotate enrollment secret | `scm server devices token --rotate` | `docker compose -f container/docker-compose.yml exec scm scm server devices token --rotate` |
| List all devices | `scm server devices list` | `docker compose -f container/docker-compose.yml exec scm scm server devices list` |
| Approve a device | `scm server devices approve <id_or_fp>` | `docker compose -f container/docker-compose.yml exec scm scm server devices approve <id_or_fp>` |
| Revoke a device | `scm server devices revoke <id_or_fp>` | `docker compose -f container/docker-compose.yml exec scm scm server devices revoke <id_or_fp>` |

*(If `scm` is not on your `PATH`, replace `scm` with `python SimpleCredentialManagerCli.py`.)*

### Understanding device statuses

| Status | Meaning | What happens when the client connects? |
|---|---|---|
| `PENDING` | Enrolled with the valid secret, waiting for host approval. | `/api/v1/devices/status` returns pending details and fingerprint; protected API routes return `404 {"detail":"Service unavailable"}`. |
| `APPROVED` | Approved by the server host. | Client can reach the master-password unlock screen and use the vault. |
| `REVOKED` | Access was revoked by the server host. | Protected API routes and status checks return `404 {"detail":"Service unavailable"}`. To reconnect, re-enroll as a new device and approve it again. |

> **Why `404` instead of `401`?** This is intentional: unapproved, revoked, or missing device tokens all receive a generic `404 {"detail":"Service unavailable"}` response so automated scanners cannot tell a protected endpoint exists.

---

## Quick troubleshooting

| Problem | Fix |
|---|---|
| `503 Vault is not initialized` when enrolling | Run `scm list` (or `docker compose ... exec scm scm list`) on the server host first to create the master password. |
| `403 Invalid or missing enrollment secret` | Confirm you copied the current token with `scm server devices token --generate`. If the token was rotated, use the new one. |
| Stuck on **Pending Approval** | Run `scm server devices list` and verify the status says `APPROVED`. Make sure you approved the exact ID/fingerprint shown on the client. |
| `approve` says `Device not found` | Run `approve` on the same machine/user/config directory (or same Docker Compose project) as the running server so it reads the same `devices.json`. |
| Desktop says `Device not approved or service unavailable` | Either the device is still `PENDING`, was `REVOKED`, or the client's `remote_client.json` points to an old registration. Check `devices list`, or re-register and approve again. |
| Lost a laptop or browser | Immediately run `scm server devices revoke <id_or_fp>` on the server host. Also rotate the enrollment secret if needed. |

For reverse-proxy subpath setup, server logs, backups, and security hardening, see the [Server Guide](server-guide.md). For deeper debugging, see [Troubleshooting](troubleshooting.md).
