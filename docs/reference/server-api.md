# Server API Reference

This reference describes the HTTP API implemented by `dev/abhishekraha/secretmanager/server/ServerApp.py` (`create_app`). For setup, device approval, reverse-proxy configuration, and operational guidance, see the [Server Guide](../server-guide.md).

## Base URL, prefixes, and interactive docs

- Default local base: `http://127.0.0.1:8080`
- API namespace: `/api/v1`
- Interactive schema: `GET /docs`
- OpenAPI document: `GET /openapi.json`

`scm server start --prefix /password` strips trailing slashes only (`prefix.rstrip("/")`). Pass the leading slash in the prefix. The app mounts every API and page route at both `/` and the normalized prefix (for example `/password/api/v1/secrets`), and sets FastAPI `root_path` to the prefix. The client/browser therefore needs to use the same normalized prefix for pages and API calls.

The device gatekeeper also accepts an `X-Forwarded-Prefix` request header. If the header value matches the start of the incoming path, the middleware strips that prefix before matching exempt paths and rewrites the request scope so the route matches. This supports a reverse proxy that forwards the prefixed path.

## Headers and authentication layers

Protected requests pass through two independent checks:

1. **Device gatekeeper (middleware):** every non-exempt request must include `X-Device-Token` whose SHA-256 fingerprint matches an `APPROVED` device in `devices.json`. Missing, unknown, `PENDING`, or `REVOKED` tokens receive `404` with `{"detail": "Service unavailable"}`. See [Device gatekeeper and encryption](#device-gatekeeper-and-encryption).
2. **Session check (secret and TOTP routes):** the request must present a valid session token in one of:
   - the `scm_session` cookie (set by unlock),
   - the `X-Session-Token` header, or
   - an `Authorization: Bearer <token>` header.

   Cookie takes precedence over `X-Session-Token`, which takes precedence over `Authorization`. Invalid, missing, expired, or locked-vault sessions return `401`:
   - `{"detail": "Unauthorized: active session required"}`
   - `{"detail": "Vault is locked"}`

The auth routes (`/api/v1/auth/unlock`, `/api/v1/auth/status`, `/api/v1/auth/lock`) are **device-gated but not session-gated**; `/api/v1/auth/status` in particular does not require a session token.

## Exempt paths

The following paths skip the device-token gatekeeper:

- `/` (web dashboard)
- `/healthz`
- `/style.css`
- `/app.js`
- `/favicon.ico`
- `/enroll`
- `/api/v1/devices/enroll`
- `/api/v1/devices/status`
- `/docs`
- `/openapi.json`
- `/static/*`

`/enroll` still returns `503` when the vault is not initialized. `/docs` and `/openapi.json` are publicly reachable unless blocked by a reverse proxy.

## Device gatekeeper and encryption

### Gatekeeper behavior

For non-exempt requests:

- Missing `X-Device-Token` → `404 {"detail": "Service unavailable"}`.
- Unknown/pending/revoked token → `404 {"detail": "Service unavailable"}`.
- The server logs a `WARNING` with method, path, client IP, and (when the token matches a known device) device ID, status, fingerprint, and an approve hint. Raw device tokens are never logged.

### Transport payload encryption (v2 X25519 E2E & legacy v1)

SCM supports two transport encryption modes:

1. **v2 X25519 bidirectional E2E (recommended; default on desktop, CLI, browser, and MCP):**
   - Requests include `X-Transport-Version: 2`, `X-Device-Id`, `X-Timestamp`, and `X-Nonce` (with replay rejection).
   - Both request **and** response payloads are encrypted with AES-256-GCM using directional keys derived from the device/server X25519 ECDH shared secret (`C2S` and `S2C` AAD bindings).
   - Session tokens are never sent in cleartext: they travel inside the encrypted body (`_scm_session_token`) or `X-Session-Envelope` header on `GET`/`DELETE`, and are strictly bound to `device_id`.
   - The browser SPA uses the offline vendored bundle `static/vendor/scm-crypto-v2.bundle.js` (zero CDN).
2. **v1 request-only encryption (legacy fallback):**
   - For `POST`, `PUT`, and `PATCH` JSON objects containing both `"iv"` and `"ciphertext"`, the middleware decrypts using `HKDF-SHA256(ikm=device_token, salt="scm-transport-v1", info="scm-payload-encryption-v1", length=32)`.
   - Responses are plain JSON in v1 mode; always use HTTPS/TLS in production.

Invalid/malformed envelopes return `400 {"detail": "Failed to decrypt transport payload: invalid or malformed data"}`.

### Additional v4.x endpoints

- `GET /api/v1/secrets` — returns **metadata only** by default (no optimistic loading of passwords or TOTP seeds; fetch individual secrets on demand).
- `GET/POST /api/v1/auth/ping` — refreshes the calling session's 60-second inactivity timer while the user is actively interacting (vs. `/api/v1/auth/status`, which checks status without extending idle time).
- `POST /mcp` — bundled read-only JSON-RPC 2.0 MCP endpoint behind the same device gatekeeper, v2 E2E encryption, and device-bound session auth; strictly scoped to secrets tagged `mcp-allowed`. See the [MCP Server Guide](../mcp-server.md).

## Routes

### Device enrollment and status

#### `POST /api/v1/devices/enroll?secret=<enrollment_secret>`

Status: `202 Accepted`. Exempt from the device gatekeeper.

Query parameters:

- `secret` (required): current enrollment token from `devices.json`. Omitting the parameter entirely returns `422`; an empty or incorrect value returns `403`.

Request body (`application/json`):

```json
{
  "device_name": "My laptop"
}
```

`device_name` must be a non-empty string (`min_length=1`).

Responses:

- `202 Accepted` — a pending device record plus the one-time raw `device_token`:

  ```json
  {
    "device_id": "dev-1a2b3c4d",
    "device_name": "My laptop",
    "client_ip": "192.0.2.10",
    "fingerprint": "<sha256 hex of device_token>",
    "status": "PENDING",
    "created_at": "2026-01-01 12:34:56",
    "updated_at": "2026-01-01 12:34:56",
    "device_token": "<64 hex chars>"
  }
  ```

  The server stores only the fingerprint; the raw `device_token` is returned once and must be saved by the client. The server logs a warning with the device ID, name, fingerprint, client IP, and the approval hint command.
- `503 Service Unavailable` — vault is not initialized:

  ```json
  {"detail": "Vault is not initialized. Please set up the master password on the server first."}
  ```
- `403 Forbidden` — `{"detail": "Invalid or missing enrollment secret"}` for an empty or wrong `secret`.
- `422 Unprocessable Entity` — missing `secret` query parameter or malformed request body (FastAPI validation detail).

#### `GET /api/v1/devices/status`

Headers: `X-Device-Token` (no session token required).

Responses:

- Approved device: `200 {"approved": true}`
- Pending device: `200`

  ```json
  {
    "approved": false,
    "status": "PENDING",
    "device_id": "dev-1a2b3c4d",
    "device_name": "My laptop",
    "fingerprint": "<sha256 hex>"
  }
  ```

- Missing, unknown, revoked, or otherwise non-approved/non-pending token: `404 {"detail": "Service unavailable"}`

### Authentication and sessions

#### `POST /api/v1/auth/unlock`

Headers: `X-Device-Token` (approved required). No session token required.

Request body:

```json
{
  "password": "<master password>"
}
```

Responses:

- `200 OK` on success:

  ```json
  {"unlocked": true, "token": "<session token>", "session_token": "<same token>"}
  ```

  The response also sets the cookie `scm_session=<session token>; Path=/; HttpOnly; SameSite=strict`. `token` and `session_token` are the same value.
- `401 Unauthorized` on failure. The response body contains `detail`, `unlocked: false`, and the nested lockout object:

  ```json
  {
    "detail": "Invalid master password",
    "unlocked": false,
    "lockout": {
      "is_locked_out": false,
      "remaining_seconds": 0,
      "failed_attempts": 1,
      "remaining_attempts_before_lockout": 1
    }
  }
  ```

  `detail` is sanitized to `"Invalid master password"` for ordinary failures, or passed through as the lockout message (`"Too many failed attempts. Try again in N second(s)."`) or the empty-password message. Each failed attempt updates the persisted lockout state. After 3 failed attempts, lockout starts at 30 seconds and doubles up to 900 seconds.
- `422 Unprocessable Entity` if `password` is missing/empty per the request model (`min_length=1`).

#### `GET /api/v1/auth/status`

Headers: `X-Device-Token` (approved required). No session token required.

Response `200`:

```json
{
  "unlocked": true,
  "lockout": {
    "is_locked_out": false,
    "remaining_seconds": 0,
    "failed_attempts": 0,
    "remaining_attempts_before_lockout": 3
  }
}
```

`unlocked` reflects whether the global vault service is currently unlocked. This route does not validate or refresh the caller's session.

#### `POST /api/v1/auth/lock`

Headers: `X-Device-Token` (approved required). A session token is optional, in the cookie, `X-Session-Token`, or `Authorization: Bearer`.

Behavior:

- If a session token is present, that token is terminated/removed.
- The vault is then locked immediately (`svc.lock_vault()`) even if other sessions remain active.
- The response deletes the `scm_session` cookie (`Path=/`) and returns `200 {"unlocked": false}`.
- This route is not session-gated, so it works with an expired or missing session token as long as the device is approved.

### Secrets

All secret routes require both an approved `X-Device-Token` and a valid session token. Secret objects returned by the API use these fields (`Secret.to_dict()`):

| Field | Type | Notes |
|---|---|---|
| `name` | string | Unique credential name. |
| `username` | string | May be empty. |
| `password` | string | Plaintext in the API response. |
| `url` | string | May be empty. |
| `comments` | string | May be empty. |
| `created_at` | string | ISO 8601 timestamp. |
| `updated_at` | string or null | ISO 8601 timestamp, or `null` if never updated. |
| `tags` | array of strings | May be empty. |
| `category` | string | Default `login`. |
| `favorite` | boolean | Included for compatibility. |
| `is_favorite` | boolean | Same value as `favorite`. |
| `totp_secret` | string | Base32 secret or `otpauth://` URI; empty string if not configured. Returned in plaintext. |

#### `GET /api/v1/secrets?filter=<text>`

List all secrets, sorted by lowercased name. The optional `filter` query parameter is a case-insensitive substring match against the space-joined `name`, `username`, `url`, and `comments` fields.

Response `200`: JSON array of secret objects.

#### `POST /api/v1/secrets`

Create a secret. Status `201 Created`.

Request body:

```json
{
  "name": "github",
  "username": "alice",
  "password": "secret",
  "url": "https://github.com",
  "comments": "",
  "category": "login",
  "is_favorite": false,
  "totp_secret": null,
  "tags": []
}
```

Only `name` is required (`min_length=1`); other fields default to `""`, `category="login"`, `is_favorite=false`, `totp_secret=null`, `tags=null`.

Responses:

- `201 Created`: `{"status": "created", "name": "github"}`
- `400 Bad Request`: `{"detail": "..."}` for service validation errors such as a duplicate or empty name.
- `422 Unprocessable Entity`: malformed request body.

#### `GET /api/v1/secrets/{name}`

Retrieve a secret by exact name (path parameter).

Responses:

- `200 OK`: secret object.
- `404 Not Found`: `{"detail": "Secret '<name>' not found"}`

#### `PUT /api/v1/secrets/{name}`

Update a secret. The route accepts a JSON body with any of: `name` (to rename), `username`, `password`, `url`, `comments`, `category`, `is_favorite`, `totp_secret`, `tags`.

> **Important:** The route passes only non-null fields to `SecretManagerService.update_secret()`, but that service method always calls `set_url(url or "")` and `set_comments(comments or "")` with default `""`. Therefore any full or partial update that omits `url` or `comments` clears those fields. Always include the current `url` and `comments` values in every `PUT` body, even when they are empty strings.

Responses:

- `200 OK`: `{"status": "updated", "name": "<new name or original name>"}`. If the body includes `name`, that value is returned and the secret is renamed (when it differs).
- `400 Bad Request`: validation errors such as renaming onto an existing name.
- `404 Not Found`: secret does not exist.
- `422 Unprocessable Entity`: malformed body.

#### `DELETE /api/v1/secrets/{name}`

Delete a secret by exact name.

Responses:

- `200 OK`: `{"status": "deleted", "name": "<name>"}`
- `404 Not Found`: `{"detail": "Secret '<name>' not found"}`

### TOTP

#### `GET /api/v1/totp/{name}`

Requires approved device and valid session. Generates the current TOTP code for a secret.

Response `200`:

```json
{
  "code": "123456",
  "formatted_code": "123 456",
  "remaining_seconds": 24,
  "progress": 0.2
}
```

Responses:

- `404 Not Found` — `{"detail": "Secret '<name>' not found"}` or `{"detail": "No TOTP secret configured for '<name>'"}`
- `400 Bad Request` — `{"detail": "Failed to generate TOTP: ..."}` if the stored secret cannot generate a code.

### Pages, static files, and health

These routes are exempt from the device gatekeeper:

| Method and path | Behavior |
|---|---|
| `GET /` | Serves `static/index.html` (the web dashboard). |
| `GET /enroll` | Serves `static/index.html` (enrollment view). Returns `503` if the vault is uninitialized. |
| `GET /style.css` | Serves the dashboard stylesheet. |
| `GET /app.js` | Serves the dashboard JavaScript. |
| `GET /favicon.ico` | Returns `204 No Content`. |
| `GET /static/*` | Static assets mounted from the `static/` directory. |
| `GET /healthz` | `200 {"status": "ok"}`. Does not check vault lock state. |
| `GET /docs` | FastAPI Swagger UI. |
| `GET /openapi.json` | FastAPI OpenAPI schema. |

## Error format

FastAPI routes return `{"detail": ...}` for HTTP errors. The device gatekeeper intentionally returns the same `404` body (`{"detail": "Service unavailable"}`) for missing, unknown, pending, and revoked devices on protected paths so unapproved callers cannot distinguish protected routes.

Status code summary:

| Status | Typical cause |
|---|---|
| `200` / `201` / `202` | Successful request (enrollment is `202`; secret creation is `201`). |
| `204` | `GET /favicon.ico`. |
| `400` | Invalid secret/TOTP operation, malformed encrypted transport payload, or encrypted payload without a device token. |
| `401` | Missing/expired session, locked vault, or failed master-password unlock. |
| `403` | Wrong or empty enrollment secret. |
| `404` | Missing secret, missing TOTP configuration, or gatekeeper rejection (`Service unavailable`). |
| `422` | Request body/query validation failure. |
| `503` | Vault is not initialized (enrollment or `/enroll` page). |

## Example workflow (curl)

Use an approved device token (`DEVICE_TOKEN`), a session token (`SESSION_TOKEN`), and the server base URL (`SCM_URL`). Encrypted payloads are omitted here for readability; plain JSON is accepted by the server, but TLS is required in production.

```bash
# Check device approval (exempt from gatekeeper; token checked directly)
curl -s -H "X-Device-Token: $DEVICE_TOKEN" "$SCM_URL/api/v1/devices/status"

# Unlock the vault (sets the scm_session cookie; also returns token/session_token)
curl -s -c cookies.txt -H "X-Device-Token: $DEVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password":"<master password>"}' \
  "$SCM_URL/api/v1/auth/unlock"

# List secrets using the cookie or X-Session-Token
curl -s -b cookies.txt -H "X-Device-Token: $DEVICE_TOKEN" \
  "$SCM_URL/api/v1/secrets?filter=github"

# Create a secret
curl -s -b cookies.txt -H "X-Device-Token: $DEVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"example","username":"alice","password":"secret","url":"https://example.test","comments":""}' \
  "$SCM_URL/api/v1/secrets"

# Partial update must include existing url/comments to avoid clearing them
curl -s -b cookies.txt -H "X-Device-Token: $DEVICE_TOKEN" \
  -X PUT -H "Content-Type: application/json" \
  -d '{"username":"alice2","url":"https://example.test","comments":""}' \
  "$SCM_URL/api/v1/secrets/example"

# Lock the vault immediately
curl -s -b cookies.txt -H "X-Device-Token: $DEVICE_TOKEN" \
  -X POST "$SCM_URL/api/v1/auth/lock"
```
