# Simple Credential Manager (SCM) — Interactive Agent Setup Guide

If a user points you to this file (for example: *"Follow `AGENT_SETUP.md` to set up SCM for me"*), walk them through the setup **interactively**: check their environment, ask the questions below before installing or launching anything, run only the steps they choose, and verify the result.

> **Security rules (mandatory):**
> - **Never ask the user to type or paste their master password into chat.** Whenever SCM prompts to create or unlock a vault, let the user type the password directly in their own terminal or GUI window.
> - **Never print, save, or commit** `remote_client.json`, `server_key.json`, `devices.json`, enrollment secrets, vault databases (`vault.scmdb`), or `.metadata` files into the repository or shared storage.
> - Do **not** run destructive commands (`WIPE`, deleting `~/.simpleCredentialManager` or `~/.config/.simpleCredentialManager`, or `docker compose down -v`) without explicit confirmation.

---

## Step 1: Detect Environment (Read-Only)

Run quick checks silently before asking questions:

1. Operating system (Windows / macOS / Linux).
2. Python version (`python --version` or `python3 --version` — requires **3.9+**).
3. Whether `pip` is available.
4. Whether `docker` / `docker compose` is available (only needed if the user chooses Docker Server Mode).
5. Whether `.venv` already exists in the repository root.

---

## Step 2: Ask the User These Questions

Present concise, multiple-choice questions and wait for the user's answers:

1. **How do you want to run SCM?**
   - **A.** Local Desktop App & CLI (personal vault on this computer)
   - **B.** Remote Desktop Client (connect this computer's GUI to an existing SCM server)
   - **C.** Self-Hosted Server — **Native (no Docker)** (run Server Mode directly on this machine)
   - **D.** Self-Hosted Server — **Docker Compose** (run Server Mode in a container)

2. **If you chose A (Local Desktop & CLI):**
   - Prefer the **modern PySide6 GUI**, **modern CLI**, or **classic Tkinter UI**?
   - Would you like desktop shortcut launchers created (Windows: `scripts/launchers/create-desktop-shortcuts.ps1`)?

3. **If you chose B (Remote Desktop Client):**
   - What is the server URL (e.g., `https://server.example.com` or `http://192.0.2.10:8080` or with a subpath like `/password`)?
   - Do you want to enroll this device now (you will need the enrollment secret from the server host)?

4. **If you chose C or D (Self-Hosted Server Mode):**
   - Bind host / port / optional reverse-proxy prefix? (Default: `127.0.0.1:8080` for native, `0.0.0.0:8080` for Docker, no prefix.)
   - **Native (C) only:** Start in the foreground using the launcher script / CLI, or generate a Linux `systemd` unit / Windows Task Scheduler setup?
   - Do you want to initialize the vault master password and view your enrollment secret + **Server X25519 Fingerprint** right after setup?

---

## Step 3: Execute Only the Selected Path

### Path A — Local Desktop App & CLI

1. Create and activate `.venv` (if not already present) and install full dependencies (use `uv` if installed, otherwise standard `python` + `pip`):
   - **Using `uv` (any OS):**
     ```bash
     uv venv
     uv pip install -r requirements.txt
     # Optional editable CLI command `scm`: uv pip install -e .
     ```
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     python -m pip install -r requirements.txt
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     python3 -m pip install -r requirements.txt
     ```
   - Optional: install editable CLI command `scm`: `python -m pip install -e .`
2. If the user asked for Windows desktop shortcuts:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\launchers\create-desktop-shortcuts.ps1
   ```
3. Launch or tell the user how to launch their chosen surface:
   - Full Modern GUI: `python SimpleCredentialManagerUi.py`
   - Command Palette: `python SimpleCredentialManagerUi.py --palette`
   - System Tray: `python SimpleCredentialManagerUi.py --tray`
   - Modern CLI: `python SimpleCredentialManagerCli.py list`
   - Classic Tkinter UI: `python SimpleCredentialManagerUi.py --classic`
4. Tell the user to create their master password directly in the app/terminal (never in chat).

### Path B — Remote Desktop Client

1. Install dependencies (same as Path A step 1; `PySide6` and `httpx` are required).
2. Launch the desktop client pointing at the user's server URL:
   ```bash
   python SimpleCredentialManagerUi.py --remote <SERVER_URL>
   ```
3. Guide the user through enrollment:
   - Paste the **enrollment secret** (raw token or full `/enroll?secret=...` URL) and enter a friendly device name.
   - Verify the **Server Fingerprint (X25519)** displayed in the dialog matches `scm server key --show` on the server host.
   - Share the client's **Device Fingerprint** so the server host can run:
     ```bash
     scm server devices approve <fingerprint_or_id>
     ```
   - Once approved, the dialog transitions automatically to the master-password unlock screen.

### Path C — Self-Hosted Server Mode (Native, No Docker)

1. Install minimal server dependencies (no `PySide6` needed on headless hosts; use `uv` if installed, otherwise `python` + `pip`):
   - **Using `uv` (any OS):**
     ```bash
     uv venv
     uv pip install -r container/requirements-server.txt
     ```
   - **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     python -m pip install -r container\requirements-server.txt
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     python3 -m pip install -r container/requirements-server.txt
     ```
2. **Initialize the vault first** (have the user run this interactively in their terminal so they enter the master password privately):
   ```bash
   python SimpleCredentialManagerCli.py list
   ```
   *(Without this step, device enrollment returns `503 Vault is not initialized`.)*
3. Start the server using either the launcher script or direct CLI:
   - **Launcher scripts (honor `SCM_HOST`, `SCM_PORT`, `SCM_PREFIX`):**
     - Windows: `scripts\launchers\SimpleCredentialManagerServer.bat`
     - macOS / Linux: `chmod +x scripts/launchers/SimpleCredentialManagerServer.sh && ./scripts/launchers/SimpleCredentialManagerServer.sh`
   - **Direct CLI:**
     ```bash
     python SimpleCredentialManagerCli.py server start --host <HOST> --port <PORT> [--prefix <PREFIX>]
     ```
   - For a persistent Linux background service, follow the `systemd` unit example in [docs/server-guide.md](docs/server-guide.md).
4. Display the **Server X25519 Fingerprint** and generate a single-use **Enrollment Secret** (tell the user to keep the secret private):
   ```bash
   python SimpleCredentialManagerCli.py server key --show
   python SimpleCredentialManagerCli.py server devices token --generate
   ```

### Path D — Self-Hosted Server Mode (Docker Compose)

1. Confirm `docker compose` works. If the user wants a custom host port or `--prefix`, update `ports:` or `command:` in `container/docker-compose.yml` (do **not** rely on `SCM_HOST`/`SCM_PORT`/`SCM_PREFIX` env vars in Docker — the container entrypoint does not read them).
2. Build and start the container from the repository root:
   ```bash
   docker compose -f container/docker-compose.yml up -d --build
   ```
3. **Initialize the vault inside the container** (ask the user to run this interactively so they enter the master password privately):
   ```bash
   docker compose -f container/docker-compose.yml exec scm scm list
   ```
4. Show the **Server X25519 Fingerprint** and generate a single-use **Enrollment Secret**:
   ```bash
   docker compose -f container/docker-compose.yml exec scm scm server key --show
   docker compose -f container/docker-compose.yml exec scm scm server devices token --generate
   ```

---

## Step 4: Verify & Summarize

1. Verify the selected setup:
   - **Local/Remote:** Confirm `python SimpleCredentialManagerUi.py --help` (and/or `python SimpleCredentialManagerCli.py --help`) succeeds.
   - **Server (Native or Docker):** Confirm `GET http://127.0.0.1:<PORT>[<PREFIX>]/healthz` returns `{"status":"ok"}`.
2. Give the user a concise summary of:
   - Where vault & config files live:
     - Local/Native: `~/.simpleCredentialManager/vault.scmdb` and `~/.config/.simpleCredentialManager/` (`metadata`, `audit.log`, `devices.json`, `server_key.json`, `remote_client.json`).
     - Docker: volumes `scm-vault-data` and `scm-vault-config`.
   - How to approve/revoke devices using [docs/device-registration.md](docs/device-registration.md):
     - `scm server devices list`
     - `scm server devices approve <fingerprint_or_id>`
     - `scm server devices revoke <fingerprint_or_id>`
     - `scm server devices token --rotate` (recommended after onboarding)
   - Security reminder: for public/untrusted networks, put Server Mode behind HTTPS/TLS (reverse proxy like Nginx/Caddy or Tailscale). Note that Python desktop/CLI clients use **v2 X25519 bidirectional E2E encryption** while the browser SPA currently uses the v1 fallback.
