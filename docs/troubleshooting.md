# Troubleshooting

This page covers common setup, desktop, CLI, Server Mode, Docker, reverse-proxy, and recovery issues.

## Installation and launch

### `The Modern UI requires PySide6`

Install runtime dependencies:

```bash
python -m pip install -r requirements.txt
```

If you do not need PySide6, launch the classic Tkinter UI instead:

```bash
python SimpleCredentialManagerUi.py --classic
```

On headless Linux, the modern desktop UI still needs a display server (X11/Wayland). Use the CLI or Server Mode for headless hosts.

### Classic UI fails on Linux with Tk missing

Install Tk bindings for your distribution, for example on Debian/Ubuntu:

```bash
sudo apt install python3-tk
```

### Clipboard copy fails

- Windows/macOS use native clipboard APIs; ensure the app can access the desktop session's clipboard.
- Linux requires `wl-copy` (Wayland), `xclip`, or `xsel` for the best behavior; otherwise Tkinter/platform fallbacks are used. Install one:

  ```bash
  sudo apt install xclip
  # or for Wayland: wl-clipboard
  ```

- Auto-clear happens after 30 seconds only if the clipboard still contains the copied secret. If copy fails, the app lets you know; use `--show` in the CLI or reveal the field in the UI.

### Command palette hotkey does not work

The global hotkey (`Ctrl+Shift+Space`) uses `pynput`, which requires OS accessibility/input permissions and a desktop session. If it cannot register, SCM degrades gracefully; use `python SimpleCredentialManagerUi.py --palette` or the tray/sidebar to open the palette.

## Vault, login, and lockout

### Wrong master password / forgot master password

There is no recovery mechanism for the vault master password. If you have a local vault and know the password was entered correctly, check caps lock/input method. If you truly forgot it, the vault cannot be decrypted; the only reset path is wiping and starting over with a previous backup/export if you have one.

### Vault is temporarily locked out

After 3 failed attempts, lockout starts at 30 seconds and escalates up to 900 seconds. Wait for the displayed countdown to finish. Lockout state is stored in `.simpleCredentialManager.metadata` and mirrored into `vault_meta` when SQLite exists, so restarting the app does not bypass it.

### "You have exceeded the maximum attempts" wipe prompt

The wipe flow is destructive and requires typing `WIPE`. It deletes the vault database, its WAL/SHM files, metadata, legacy vault files, and `.backup` files. Stop and back up first if you can. To avoid accidental loss, copy `~/.simpleCredentialManager/` and `~/.config/.simpleCredentialManager/` before confirming.

### `Vault file could not be opened` or decryption errors

Common causes:

- `vault.scmdb` and `.metadata` are out of sync (for example, one was restored from a different backup).
- A copied database is missing/corrupt or paired with the wrong salt/verifier.

Always restore `vault.scmdb` and `.metadata` together from the same backup. Current releases do not create `.metadata.backup` and remove stale copies on startup. If an older release left `.metadata.backup` alongside `vault.scmdb` with no active `.metadata`, the app restores active metadata from that backup on startup and removes the backup; verify both paths first.

### Desktop remote mode says `Device not approved or service unavailable`

This is the deliberate gatekeeper response for a missing, pending, unapproved, or revoked device token. On the server host run:

```bash
scm server devices list
scm server devices approve <fingerprint_or_id>
```

For Docker:

```bash
docker compose -f container/docker-compose.yml exec scm scm server devices list
docker compose -f container/docker-compose.yml exec scm scm server devices approve <fingerprint_or_id>
```

Check the server logs for the pending fingerprint and client IP:

```bash
docker compose -f container/docker-compose.yml logs -f scm
```

If the device was revoked, re-register it from the enrollment screen/dialog and approve the new pending record.

## Server Mode and enrollment

### `/enroll` or enrollment returns `503 Vault is not initialized`

The server vault has no master password yet. Initialize it on the server host (or inside the container) before enrolling devices:

```bash
# Local
scm list

# Docker (prompts to create the master password, then unlocks)
docker compose -f container/docker-compose.yml exec scm scm list
```

The setup writes metadata and vault files into the persistent volumes.

### Enrollment returns `403 Invalid or missing enrollment secret` (or `422`)

- The secret is wrong, expired after rotation, or the `?secret=` query parameter is empty. Omitting the query parameter entirely yields a `422` validation error.
- Fetch the current token on the server host:

  ```bash
  scm server devices token --generate
  ```

- Rotating with `scm server devices token --rotate` invalidates the old secret for new enrollments. Already-approved devices continue working.
- When pasting into the desktop client, you can paste either the raw token or the full `/enroll?secret=...` URL; the dialog extracts the secret.

### Web page shows 404 `{"detail":"Service unavailable"}`

You are hitting a protected API endpoint without an approved device token. Load `/` or `/enroll`, complete enrollment, and wait for host-side approval. Browser developer tools may also show two initial 404s for `/api/v1/devices/status` and `/api/v1/auth/status` before enrollment; after enrollment the device token is stored and `/api/v1/devices/status` returns `PENDING` until approved.

### Pending approval never completes

- Confirm the `scm server devices list` shows the device as `APPROVED` (not just running `approve` against a typo or stale fingerprint/ID).
- Confirm the browser or desktop client is polling the same server/prefix.
- For the web UI, check whether the server is behind a reverse proxy that rewrites paths. If you use `--prefix /password`, open `https://host/password/` and send `X-Forwarded-Prefix: /password` from the proxy.
- For Docker, ensure you run `devices approve` in the same Compose project so it edits the same `scm-vault-config` volume.

### Everything returns 404 on protected endpoints after a while

The device may have been revoked, or browser/desktop storage was cleared. Re-enroll the device and approve it again. Also check that you are using a device approved for this server instance (a wiped/restored `devices.json` invalidates old device tokens).

### Server logs show a pending fingerprint but approval command says `not found`

Use the exact fingerprint or `device_id` from `scm server devices list`/logs. Make sure the command runs as the same user and against the same config directory/volume as the server process (in Docker use `docker compose exec`).

### Server starts but `docker compose` healthcheck is unhealthy

- The default container command listens on `0.0.0.0:8080`; the healthcheck probes `http://localhost:8080/healthz`.
- If you override the port in Compose `command:`, update the healthcheck or keep the internal port at 8080 and change only the host port mapping (`"8443:8080"`).
- Note that `SCM_PORT`/`SCM_HOST`/`SCM_PREFIX` environment variables are not consumed by the current entrypoint. Override via Compose `command:`.

### Reverse proxy subpath (`/password`) shows broken assets or 404 API calls

- Start the server with `--prefix /password` and make sure the proxy forwards the `/password/` path intact or sets `X-Forwarded-Prefix: /password` as shown in the [Server Guide](server-guide.md#reverse-proxy-and-subpath-hosting).
- Use a trailing slash in the public URL (`https://host/password/`) so the browser's relative assets/API base resolve under the prefix.
- Verify `curl https://host/password/healthz` returns `{"status":"ok"}`.

### Web UI shows blank or stale data after lockout/refresh

- The web session token is stored in `sessionStorage`; closing the tab/browser clears it and requires unlock again.
- If the vault was locked or the server restarted, sessions expire and API calls return `401`; unlock again.
- Clear stale device state with **Forget this device** in the UI or clear site data for that origin, then re-enroll.

## Docker

### `docker compose ... up` fails to build

Ensure you run from the repository root (or pass the correct `-f path`). The Compose build context is the repository root (`..` relative to `container/docker-compose.yml`) and the Dockerfile installs only `container/requirements-server.txt` (`cryptography`, `typer`, `rich`, `fastapi`, `uvicorn`, `httpx`) plus `SimpleCredentialManagerCli.py` and the `dev/` package. Rebuild after pulling changes:

```bash
docker compose -f container/docker-compose.yml build --no-cache
```

### Where is the vault inside the container?

- Vault data: `/home/scm/.simpleCredentialManager` (volume `scm-vault-data`)
- Config/metadata/devices/audit: `/home/scm/.config/.simpleCredentialManager` (volume `scm-vault-config`)

If you recreate volumes without backup, the vault, metadata, enrollment token, and device registry are lost. `docker compose down -v` removes the volumes; use it with care.

### Can I run `scm` inside the container?

Yes:

```bash
docker compose -f container/docker-compose.yml exec scm scm interactive
docker compose -f container/docker-compose.yml exec scm scm server devices list
docker compose -f container/docker-compose.yml exec scm scm server devices approve <fingerprint_or_id>
```

## Migration and recovery

### Legacy vault was migrated but I need to roll back

Stop the app. Copy `vault.scmdb` (and `-wal`/`-shm`) and `.metadata` somewhere safe first. Then restore:

- your backed-up legacy `.simpleCredentialManager.secret` to `~/.simpleCredentialManager/.simpleCredentialManager.secret`,
- your backed-up matching `.metadata` to `~/.config/.simpleCredentialManager/.simpleCredentialManager.metadata`,
- remove or move aside `vault.scmdb` (and WAL/SHM) so SCM treats it as a legacy vault on next launch.

The migration process keeps `.metadata` active without creating a `.metadata.backup`; `.secret` is renamed to `.simpleCredentialManager.secret.backup`. Never overwrite an active metadata file with a mismatched copy unless you are certain both match the vault you are restoring.

### CSV import requirements

Legacy CSV import expects a header with at least:

```csv
name,username,password,url,comments,created_at,updated_at
```

Bulk insert expects exactly:

```csv
name,username,password,url,comments
```

CSV exports are plaintext and omit TOTP secrets, categories, favorites, and tags. Use encrypted backups or a direct copy of `vault.scmdb` + `.metadata` for full-fidelity backups.

### Update warning on startup

The legacy CLI startup check and desktop UI can show a newer/stale release warning by contacting GitHub's latest release API. Offline machines may see fallback warnings/errors; this does not affect vault operation. If the update flow fails in your environment, download the release manually from the repository releases page.

## Still stuck?

Open an issue at [github.com/abhishekraha/SimpleCredentialManager/issues](https://github.com/abhishekraha/SimpleCredentialManager/issues) with:
- SCM version (`v3.2.0` or the command output header),
- operating system and Python version,
- interface used (modern UI/classic UI/modern CLI/legacy CLI/server/web),
- redacted error messages and relevant server log lines.

Never share your master password, enrollment secret, device token, decrypted vault files, or unredacted backups.
