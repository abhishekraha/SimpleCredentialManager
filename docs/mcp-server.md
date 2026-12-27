# Bundled MCP Server (AI Agents)

SCM bundles a zero-dependency **Model Context Protocol (MCP)** endpoint directly inside Server Mode at `POST /mcp`, paired with two CLI commands (`scm mcp enroll` and `scm mcp bridge`) so AI coding agents can fetch credentials safely over the same **v2 X25519 bidirectional E2E encrypted transport** used by desktop and browser clients.

## Security model

- **Same device handshake & gatekeeper:** An AI agent machine must enroll with a single-use enrollment token (`scm server devices token --generate`), pin the server's X25519 fingerprint, and be approved on the server host before it can reach `/mcp`. Unapproved or revoked devices receive `HTTP 404 {"detail": "Service unavailable"}`.
- **Full v2 X25519 E2E encryption on the wire:** Standard MCP clients speak plain JSON-RPC 2.0 over `stdio`, so `scm mcp bridge` acts as a local stdio adapter that encrypts every request and decrypts every response using X25519 + AES-256-GCM.
- **Strictly read-only & tag-scoped (`mcp-allowed`):** Only secrets tagged **`mcp-allowed`** (case-insensitive) are visible to MCP tools. All other secrets are hidden from `list_secrets` and denied with an error on `get_secret` / `get_totp`.
- **No secret leaks in listings or TOTP:**
  - `list_secrets` returns metadata only (no passwords, no raw TOTP seeds).
  - `get_totp` returns the current 6-digit code and countdown only (never the raw TOTP secret seed).
- **Activity logging:** Every access and denial is logged via `uvicorn.error` with `device_id`, `client_ip`, and secret name (never secret values or tokens).

## Available MCP tools

| Tool | Arguments | Behavior |
|---|---|---|
| `list_secrets` | *(optional)* `filter` | Lists metadata for secrets tagged `mcp-allowed`. Passwords and TOTP seeds are omitted. |
| `get_secret` | `name` | Returns the credential record for `name` **only** if it has the `mcp-allowed` tag. |
| `get_totp` | `name` | Returns the live TOTP code and remaining seconds for `name` **only** if it has the `mcp-allowed` tag (raw seed is never returned). |

## Setup walkthrough

### 1. Tag allowed secrets

In the SCM desktop UI, browser dashboard, or CLI, add the tag **`mcp-allowed`** to each secret an AI agent should be allowed to read. Secrets without this tag are completely inaccessible via MCP.

### 2. Generate an enrollment token on the server host

```bash
scm server devices token --generate
```

*(Docker: prefix with `docker compose -f container/docker-compose.yml exec scm`.)*

### 3. Enroll the AI agent machine

On the machine running your AI agent:

```bash
scm mcp enroll \
  --server https://scm.example.com \
  --secret <ENROLLMENT_TOKEN> \
  --name "Cursor-Agent"
```

This generates a local X25519 keypair, saves the enrollment config (mode `0600` on POSIX), pins the server's X25519 public key fingerprint, and prints a **Device Fingerprint** along with the approval command.

> If `scm` is not on your `PATH`, run `python SimpleCredentialManagerCli.py mcp enroll ...` or `uv run SimpleCredentialManagerCli.py mcp enroll ...`.

### 4. Approve the device on the server host

Verify that the **Server Fingerprint** printed during enrollment matches `scm server key --show` (if applicable), then approve the agent device:

```bash
scm server devices list
scm server devices approve <DEVICE_FINGERPRINT_OR_ID>
```

### 5. Configure your MCP client

Point any stdio-capable MCP client (Claude Desktop, Cursor, Windsurf, Cline, etc.) at `scm mcp bridge`:

```json
{
  "mcpServers": {
    "scm": {
      "command": "scm",
      "args": ["mcp", "bridge", "--server", "https://scm.example.com"],
      "env": {
        "SCM_MASTER_PASSWORD": "<YOUR_MASTER_PASSWORD>"
      }
    }
  }
}
```

Using `uv` from a source checkout:

```json
{
  "mcpServers": {
    "scm": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/path/to/SimpleCredentialManager",
        "SimpleCredentialManagerCli.py",
        "mcp",
        "bridge",
        "--server",
        "https://scm.example.com"
      ],
      "env": {
        "SCM_MASTER_PASSWORD": "<YOUR_MASTER_PASSWORD>"
      }
    }
  }
}
```

Optional: pass `--config /path/to/agent_remote_client.json` to both `scm mcp enroll` and `scm mcp bridge` if you want a separate enrollment file from your desktop client.

> **Important:** `scm mcp bridge` strictly reserves `stdout` for MCP JSON-RPC frames and sends diagnostics to `stderr`. On exit, it calls `/api/v1/auth/lock` to lock the session immediately.

## Revoking access

To cut off an AI agent immediately:

```bash
scm server devices revoke <DEVICE_FINGERPRINT_OR_ID>
```

Revocation takes effect on the very next request — `/mcp` immediately returns `HTTP 404 {"detail": "Service unavailable"}`.

## Troubleshooting

- **`MCP device is not enrolled`** — Run `scm mcp enroll` first (and verify `--config` matches if you used a custom path).
- **`SCM_MASTER_PASSWORD environment variable is required`** — Set `SCM_MASTER_PASSWORD` in your MCP client's `env` block.
- **`404 Service unavailable`** — The device is still `PENDING`, has been `REVOKED`, or the server cannot verify the pinned device credentials. Check `scm server devices list`.
- **`Access denied ... missing 'mcp-allowed' tag`** — Add the `mcp-allowed` tag to the secret in SCM.
- **Server fingerprint mismatch** — Stop and verify the server host's key with `scm server key --show` before deleting or re-enrolling the client config.
