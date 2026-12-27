"""
Lightweight, zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 handler
bundled directly inside SCM Server Mode at POST /mcp.

Security invariants:
- Reuses SCM's existing device gatekeeper, v2 X25519 transport encryption, and session auth.
- Strictly scoped to secrets tagged with "mcp-allowed" (case-insensitive).
- Read-only: exposes only list_secrets (metadata only), get_secret (on demand), and get_totp (code only).
- Never exposes destructive operations, raw TOTP seeds, or vault management commands.
"""

import json
import logging
from typing import Any, Dict, List, Optional

from dev.abhishekraha.secretmanager.config.SecretManagerConfig import APP_VERSION
from dev.abhishekraha.secretmanager.core.TotpService import TotpService

MCP_PROTOCOL_VERSION = "2024-11-05"
MCP_ALLOWED_TAG = "mcp-allowed"

activity_logger = logging.getLogger("uvicorn.error")

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_secrets",
        "description": (
            "List credentials authorized for AI/MCP access (tagged 'mcp-allowed'). "
            "Returns metadata only — never passwords or TOTP seeds."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "description": "Optional case-insensitive substring filter applied to name/username/URL.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_secret",
        "description": (
            "Retrieve a single credential by exact name. Only succeeds for secrets tagged "
            "'mcp-allowed'. Every access is audited on the server."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Exact secret name to retrieve.",
                }
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_totp",
        "description": (
            "Generate the current RFC 6238 TOTP code for a secret tagged 'mcp-allowed'. "
            "Returns the code and remaining seconds, never the raw TOTP seed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Exact secret name with TOTP configured.",
                }
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
]


def _has_mcp_allowed_tag(secret: Any) -> bool:
    raw_tags = secret.get_tags() if hasattr(secret, "get_tags") else getattr(secret, "tags", None)
    if not isinstance(raw_tags, (list, tuple, set)):
        return False
    return any(str(t).strip().lower() == MCP_ALLOWED_TAG for t in raw_tags)


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text_result(payload: Any, is_error: bool = False) -> Dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def handle_mcp_request(
    body: Dict[str, Any],
    service: Any,
    device_id: str = "unknown",
    client_ip: str = "unknown",
) -> Optional[Dict[str, Any]]:
    """
    Processes a single MCP JSON-RPC 2.0 request dict.
    Returns a JSON-RPC response dict, or None for notifications (no 'id').
    """
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")

    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}

    # Notifications carry no id and expect no response body.
    if method == "notifications/initialized" or (req_id is None and isinstance(method, str) and method.startswith("notifications/")):
        return None

    if not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

    # 1. MCP Handshake
    if method == "initialize":
        activity_logger.info(
            "MCP initialized: device_id=%s client_ip=%s",
            device_id, client_ip,
        )
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "simple-credential-manager",
                    "version": APP_VERSION.lstrip("v"),
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    # 2. Tool Discovery
    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})

    # 3. Tool Execution (strictly scoped to 'mcp-allowed')
    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")

        if tool_name == "list_secrets":
            filter_text = str(args.get("filter", "") or "")
            records = service.get_secret_records(filter_text)
            allowed = [r for r in records if _has_mcp_allowed_tag(r)]
            metadata = [
                {
                    "name": r.get_name(),
                    "username": r.get_username(),
                    "url": r.get_url(),
                    "category": r.get_category(),
                    "has_totp": bool(r.get_totp_secret()),
                    "tags": list(r.get_tags() or []),
                }
                for r in allowed
            ]
            activity_logger.info(
                "MCP list_secrets: device_id=%s client_ip=%s allowed_count=%d filter_applied=%s",
                device_id, client_ip, len(metadata), bool(filter_text),
            )
            return _jsonrpc_result(req_id, _tool_text_result(metadata))

        if tool_name == "get_secret":
            secret_name = str(args.get("name", "") or "").strip()
            if not secret_name:
                return _jsonrpc_result(req_id, _tool_text_result("Missing required argument: 'name'", is_error=True))
            secret = service.get_secret(secret_name)
            if not secret:
                return _jsonrpc_result(req_id, _tool_text_result(f"Secret '{secret_name}' not found.", is_error=True))
            if not _has_mcp_allowed_tag(secret):
                activity_logger.warning(
                    "MCP DENIED get_secret (missing '%s' tag): device_id=%s client_ip=%s name=%r",
                    MCP_ALLOWED_TAG, device_id, client_ip, secret_name,
                )
                return _jsonrpc_result(
                    req_id,
                    _tool_text_result(
                        f"Access denied: secret '{secret_name}' is not tagged '{MCP_ALLOWED_TAG}'.",
                        is_error=True,
                    ),
                )
            activity_logger.info(
                "MCP get_secret: device_id=%s client_ip=%s name=%r",
                device_id, client_ip, secret_name,
            )
            return _jsonrpc_result(
                req_id,
                _tool_text_result(
                    {
                        "name": secret.get_name(),
                        "username": secret.get_username(),
                        "password": secret.get_password(),
                        "url": secret.get_url(),
                        "comments": secret.get_comments(),
                        "category": secret.get_category(),
                        "has_totp": bool(secret.get_totp_secret()),
                    }
                ),
            )

        if tool_name == "get_totp":
            secret_name = str(args.get("name", "") or "").strip()
            if not secret_name:
                return _jsonrpc_result(req_id, _tool_text_result("Missing required argument: 'name'", is_error=True))
            secret = service.get_secret(secret_name)
            if not secret:
                return _jsonrpc_result(req_id, _tool_text_result(f"Secret '{secret_name}' not found.", is_error=True))
            if not _has_mcp_allowed_tag(secret):
                activity_logger.warning(
                    "MCP DENIED get_totp (missing '%s' tag): device_id=%s client_ip=%s name=%r",
                    MCP_ALLOWED_TAG, device_id, client_ip, secret_name,
                )
                return _jsonrpc_result(
                    req_id,
                    _tool_text_result(
                        f"Access denied: secret '{secret_name}' is not tagged '{MCP_ALLOWED_TAG}'.",
                        is_error=True,
                    ),
                )
            totp_secret = secret.get_totp_secret()
            if not totp_secret:
                return _jsonrpc_result(
                    req_id,
                    _tool_text_result(f"Secret '{secret_name}' does not have TOTP configured.", is_error=True),
                )
            try:
                res = TotpService.generate_totp(totp_secret)
            except Exception as exc:
                return _jsonrpc_result(req_id, _tool_text_result(f"Failed to generate TOTP: {exc}", is_error=True))
            activity_logger.info(
                "MCP get_totp: device_id=%s client_ip=%s name=%r",
                device_id, client_ip, secret_name,
            )
            return _jsonrpc_result(req_id, _tool_text_result(res))

        return _jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")
