import json
import logging
import os
from typing import List, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Header, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from pydantic import BaseModel, Field

from dev.abhishekraha.secretmanager.core.SecretManagerService import SecretManagerService
from dev.abhishekraha.secretmanager.core.TotpService import TotpService
from dev.abhishekraha.secretmanager.model.Secret import Secret
from dev.abhishekraha.secretmanager.server.DeviceRegistry import DeviceRegistry
from dev.abhishekraha.secretmanager.server.McpHandler import handle_mcp_request
from dev.abhishekraha.secretmanager.server.SessionManager import ServerSessionManager
from dev.abhishekraha.secretmanager.server.TransportCrypto import (
    ReplayCache,
    ServerKeyManager,
    TRANSPORT_VERSION_V2,
    V2_DIRECTION_C2S,
    V2_DIRECTION_S2C,
    build_aad,
    decrypt_envelope,
    decrypt_payload,
    encrypt_envelope,
    is_timestamp_valid,
    is_v2_envelope,
    verify_request_proof,
)


logger = logging.getLogger(__name__)
# Uvicorn configures "uvicorn.error" at INFO level so activity events appear in console/Docker logs.
activity_logger = logging.getLogger("uvicorn.error")


# Pydantic Request Models
class DeviceEnrollRequest(BaseModel):
    device_name: str = Field(..., min_length=1)
    client_public_key: Optional[str] = None


class AuthUnlockRequest(BaseModel):
    password: str = Field(..., min_length=1)


class SecretCreateRequest(BaseModel):
    name: str = Field(..., min_length=1)
    username: str = ""
    password: str = ""
    url: str = ""
    comments: str = ""
    category: str = "login"
    is_favorite: bool = False
    totp_secret: Optional[str] = None
    tags: Optional[List[str]] = None


class SecretUpdateRequest(BaseModel):
    name: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    url: Optional[str] = None
    comments: Optional[str] = None
    category: Optional[str] = None
    is_favorite: Optional[bool] = None
    totp_secret: Optional[str] = None
    tags: Optional[List[str]] = None


def create_app(
    service: Optional[SecretManagerService] = None,
    registry: Optional[DeviceRegistry] = None,
    session_manager: Optional[ServerSessionManager] = None,
    prefix: str = "",
    key_manager: Optional[ServerKeyManager] = None,
) -> FastAPI:
    """
    Factory function creating the FastAPI application for SCM Server Mode.
    Configures device gatekeeper middleware, v2 X25519 bidirectional E2E
    payload encryption, session validation, enrollment, auth, and secret CRUD endpoints.
    """
    svc = service if service is not None else SecretManagerService("scm-server")
    reg = registry if registry is not None else DeviceRegistry()
    sess_mgr = session_manager if session_manager is not None else ServerSessionManager(service=svc)
    keys = key_manager if key_manager is not None else ServerKeyManager()
    # Ensure server X25519 keypair exists immediately on startup.
    keys.load_or_create_keypair()
    replay_cache = ReplayCache()

    # Initialize service
    try:
        svc.initialize()
    except Exception:
        pass

    normalized_prefix = prefix.rstrip("/") if prefix else ""

    fastapi_kwargs = {
        "title": "Simple Credential Manager Server",
        "version": "1.0.0",
    }
    if normalized_prefix:
        fastapi_kwargs["root_path"] = normalized_prefix

    app = FastAPI(**fastapi_kwargs)

    api_router = APIRouter()

    # Helper dependency for session check
    def require_session(
        request: Request,
        x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
    ) -> str:
        # For v2 requests, prefer session token decrypted from inside the v2 envelope/header
        # so no session credential ever travels in cleartext headers or cookies.
        v2_token = getattr(request.state, "v2_session_token", None)
        token = v2_token or request.cookies.get("scm_session") or x_session_token
        if not token:
            auth_header = request.headers.get("Authorization")
            if auth_header and auth_header.startswith("Bearer "):
                token = auth_header[7:].strip()

        expected_device = getattr(request.state, "v2_device_id", None)
        if expected_device is not None:
            is_valid = sess_mgr.validate_session(token, expected_device_id=expected_device)
        else:
            is_valid = sess_mgr.validate_session(token)
        if not token or not is_valid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: active session required",
            )
        if not svc.is_unlocked():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vault is locked",
            )
        return token

    # Helper dependency to resolve a safe, non-secret device_id for sessions and logs.
    # Never returns raw X-Device-Token.
    def get_current_device_id(
        x_device_id: Optional[str] = Header(None, alias="X-Device-Id"),
        x_device_token: Optional[str] = Header(None, alias="X-Device-Token"),
    ) -> str:
        if x_device_id:
            return x_device_id
        if x_device_token:
            try:
                record = reg.get_device_by_token(x_device_token)
                if isinstance(record, dict) and record.get("device_id"):
                    return str(record["device_id"])
            except Exception:
                pass
        return "unknown"

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    # Enrollment Endpoints
    @api_router.get("/api/v1/devices/server-key")
    def get_server_key():
        key_data = keys.load_or_create_keypair()
        return {
            "public_key": key_data["public_key"],
            "fingerprint": key_data["fingerprint"],
            "protocol_version": TRANSPORT_VERSION_V2,
            "algorithm": "X25519",
        }

    @api_router.post("/api/v1/devices/enroll", status_code=status.HTTP_202_ACCEPTED)
    def enroll_device(
        payload: DeviceEnrollRequest,
        request: Request,
        secret: str = Query(...),
    ):
        if not svc.is_initialized():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Vault is not initialized. Please set up the master password on the server first.",
            )
        client_ip = request.client.host if request.client else "unknown"
        # Prefer multi-user single-use token pool when available on real DeviceRegistry;
        # fall back to legacy single-token check for mock registries in older unit tests.
        import secrets as _secrets
        ref_code = f"ENR-{_secrets.token_hex(3).upper()}"
        generic_detail = (
            f"Invalid enrollment secret. Share reference code {ref_code} with your "
            "administrator to get the exact root cause."
        )
        if hasattr(reg, "consume_enrollment_token"):
            ok, internal_reason = reg.consume_enrollment_token(secret)
            if ok is False:
                # Log exact root cause keyed by ref_code on host, while returning only the
                # opaque reference code to external callers to prevent token enumeration.
                activity_logger.warning(
                    "Enrollment rejected [%s]: reason=%s client_ip=%s device_name=%r",
                    ref_code, internal_reason, client_ip, payload.device_name,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=generic_detail,
                )
        else:
            expected_secret = reg.get_or_create_enrollment_token(rotate_if_expired=False)
            if not secret or secret != expected_secret:
                activity_logger.warning(
                    "Enrollment rejected [%s]: reason=UNKNOWN client_ip=%s device_name=%r",
                    ref_code, client_ip, payload.device_name,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=generic_detail,
                )
            if reg.is_enrollment_token_expired():
                reg.rotate_enrollment_token()
                activity_logger.warning(
                    "Enrollment rejected [%s]: reason=EXPIRED client_ip=%s device_name=%r",
                    ref_code, client_ip, payload.device_name,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=generic_detail,
                )
        if payload.client_public_key is not None:
            try:
                enrollment_result = reg.request_enrollment(
                    payload.device_name,
                    client_ip=client_ip,
                    client_public_key=payload.client_public_key,
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid client_public_key: {exc}",
                ) from exc
            key_data = keys.load_or_create_keypair()
            enrollment_result["server_public_key"] = key_data["public_key"]
            enrollment_result["server_fingerprint"] = key_data["fingerprint"]
        else:
            enrollment_result = reg.request_enrollment(payload.device_name, client_ip=client_ip)
        logger.warning(
            "Device enrollment pending approval: device_id=%s device_name=%r "
            "fingerprint=%s client_ip=%s. Approve on the server host with "
            "'scm server devices approve %s'.",
            enrollment_result.get("device_id", ""),
            payload.device_name,
            enrollment_result.get("fingerprint", ""),
            client_ip or "unknown",
            enrollment_result.get("fingerprint") or enrollment_result.get("device_id", ""),
        )
        return enrollment_result

    @api_router.get("/api/v1/devices/status")
    def get_device_status(
        request: Request,
        x_device_token: Optional[str] = Header(None, alias="X-Device-Token"),
        x_device_id: Optional[str] = Header(None, alias="X-Device-Id"),
        x_transport_version: Optional[str] = Header(None, alias="X-Transport-Version"),
        x_timestamp: Optional[str] = Header(None, alias="X-Timestamp"),
        x_nonce: Optional[str] = Header(None, alias="X-Nonce"),
        x_request_proof: Optional[str] = Header(None, alias="X-Request-Proof"),
    ):
        # v2 X25519 authenticated status check (allows PENDING and APPROVED, rejects REVOKED/unknown)
        if x_transport_version == str(TRANSPORT_VERSION_V2) and x_device_id:
            if not is_timestamp_valid(x_timestamp) or not x_nonce:
                return JSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": "Service unavailable"},
                )
            cache_key = f"{x_device_id}:{x_nonce}"
            if replay_cache.contains(cache_key):
                return JSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": "Service unavailable"},
                )
            record = reg.get_device_by_id(x_device_id)
            if not record or record.get("status") not in ("PENDING", "APPROVED"):
                return JSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": "Service unavailable"},
                )
            client_pub = record.get("public_key")
            if not isinstance(client_pub, str) or not client_pub:
                return JSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": "Service unavailable"},
                )
            status_subpath = request.url.path
            if normalized_prefix and status_subpath.startswith(normalized_prefix):
                status_subpath = status_subpath[len(normalized_prefix):] or "/"
            c2s_aad = build_aad(V2_DIRECTION_C2S, request.method, status_subpath, x_device_id, x_timestamp, x_nonce)
            server_priv = keys.get_private_key()
            if not verify_request_proof(x_request_proof or "", server_priv, client_pub, c2s_aad):
                return JSONResponse(
                    status_code=status.HTTP_404_NOT_FOUND,
                    content={"detail": "Service unavailable"},
                )
            replay_cache.add(cache_key)
            if record.get("status") == "APPROVED":
                body = {"approved": True}
            else:
                body = {
                    "approved": False,
                    "status": "PENDING",
                    "device_id": record.get("device_id", ""),
                    "device_name": record.get("device_name", ""),
                    "fingerprint": record.get("fingerprint", ""),
                }
            s2c_aad = build_aad(V2_DIRECTION_S2C, request.method, status_subpath, x_device_id, x_timestamp, x_nonce)
            encrypted = encrypt_envelope(body, server_priv, client_pub, s2c_aad, V2_DIRECTION_S2C)
            return JSONResponse(
                content=encrypted,
                headers={"X-Transport-Version": str(TRANSPORT_VERSION_V2)},
            )

        if not x_device_token:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "Service unavailable"},
            )
        if reg.is_device_approved(x_device_token):
            return {"approved": True}
        try:
            record = reg.get_device_by_token(x_device_token)
        except Exception:
            record = None
        if isinstance(record, dict) and record.get("status") == "PENDING":
            return {
                "approved": False,
                "status": "PENDING",
                "device_id": record.get("device_id", ""),
                "device_name": record.get("device_name", ""),
                "fingerprint": record.get("fingerprint", ""),
            }
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Service unavailable"},
        )

    # Auth Endpoints
    @api_router.post("/api/v1/auth/unlock")
    def auth_unlock(
        payload: AuthUnlockRequest,
        request: Request,
        response: Response,
        device_id: str = Depends(get_current_device_id),
    ):
        client_ip = _client_ip(request)
        success, message = svc.authenticate(payload.password)
        if not success:
            lockout_info = svc.get_lockout_status()
            # Sanitize message to prevent raw exception leakage
            user_detail = "Invalid master password"
            if "Too many failed attempts" in message:
                user_detail = message
            elif "cannot be empty" in message:
                user_detail = message
            activity_logger.warning(
                "Vault unlock FAILED: device_id=%s client_ip=%s reason=%r",
                device_id, client_ip, user_detail,
            )
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={
                    "detail": user_detail,
                    "unlocked": False,
                    "lockout": lockout_info,
                },
            )

        token = sess_mgr.create_session(device_id)
        activity_logger.info(
            "Vault unlocked: device_id=%s client_ip=%s",
            device_id, client_ip,
        )
        # Never emit cleartext Set-Cookie on v2 requests; client receives token inside the encrypted body.
        if not getattr(request.state, "v2_device_id", None):
            response.set_cookie(
                key="scm_session",
                value=token,
                httponly=True,
                samesite="strict",
                path="/",
            )
        return {"unlocked": True, "token": token, "session_token": token}

    @api_router.get("/api/v1/auth/status")
    def auth_status():
        unlocked = svc.is_unlocked()
        lockout_info = svc.get_lockout_status()
        return {"unlocked": unlocked, "lockout": lockout_info}

    @api_router.get("/api/v1/auth/ping")
    def auth_ping(_session: str = Depends(require_session)):
        """Lightweight keep-alive called only when the user is actively interacting with the UI."""
        return {"active": True}

    @api_router.post("/api/v1/auth/lock")
    def auth_lock(
        request: Request,
        response: Response,
        x_session_token: Optional[str] = Header(None, alias="X-Session-Token"),
        device_id: str = Depends(get_current_device_id),
    ):
        token = request.cookies.get("scm_session") or x_session_token
        if not token:
            auth_header = request.headers.get("Authorization")
            if auth_header and auth_header.startswith("Bearer "):
                token = auth_header[7:].strip()

        if token:
            sess_mgr.terminate_session(token)
        svc.lock_vault()
        activity_logger.info(
            "Vault locked: device_id=%s client_ip=%s",
            device_id, _client_ip(request),
        )

        response.delete_cookie(key="scm_session", path="/")
        return {"unlocked": False}

    # Secret CRUD Endpoints
    @api_router.get("/api/v1/secrets")
    def list_secrets(
        request: Request,
        filter: Optional[str] = Query(None, alias="filter"),
        include_secrets: bool = Query(False, alias="include_secrets"),
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        records = svc.get_secret_records(filter or "")
        activity_logger.info(
            "Secrets listed: device_id=%s client_ip=%s count=%d filter_applied=%s include_secrets=%s",
            device_id, _client_ip(request), len(records), bool(filter), include_secrets,
        )
        if include_secrets:
            return [r.to_dict() for r in records]
        # Default zero-trust behavior: return metadata only (no password or totp_secret).
        # Full secret is fetched on demand via GET /api/v1/secrets/{name}.
        metadata_list = []
        for r in records:
            d = r.to_dict()
            has_totp = bool(d.get("totp_secret"))
            d.pop("password", None)
            d.pop("totp_secret", None)
            d["has_totp"] = has_totp
            metadata_list.append(d)
        return metadata_list

    @api_router.get("/api/v1/secrets/{name}")
    def get_secret(
        name: str,
        request: Request,
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        secret = svc.get_secret(name)
        if not secret:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Secret '{name}' not found",
            )
        activity_logger.info(
            "Secret accessed: device_id=%s client_ip=%s name=%r",
            device_id, _client_ip(request), name,
        )
        return secret.to_dict()

    @api_router.post("/api/v1/secrets", status_code=status.HTTP_201_CREATED)
    def create_secret(
        payload: SecretCreateRequest,
        request: Request,
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        try:
            svc.add_secret(
                name=payload.name,
                username=payload.username,
                password=payload.password,
                url=payload.url,
                comments=payload.comments,
                category=payload.category,
                is_favorite=payload.is_favorite,
                totp_secret=payload.totp_secret,
                tags=payload.tags,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            )
        activity_logger.info(
            "Secret created: device_id=%s client_ip=%s name=%r category=%r",
            device_id, _client_ip(request), payload.name, payload.category,
        )
        return {"status": "created", "name": payload.name}

    @api_router.put("/api/v1/secrets/{name}")
    def update_secret(
        name: str,
        payload: SecretUpdateRequest,
        request: Request,
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        try:
            kwargs = {}
            if payload.name is not None:
                kwargs["new_name"] = payload.name
            if payload.username is not None:
                kwargs["username"] = payload.username
            if payload.password is not None:
                kwargs["password"] = payload.password
            if payload.url is not None:
                kwargs["url"] = payload.url
            if payload.comments is not None:
                kwargs["comments"] = payload.comments
            if payload.category is not None:
                kwargs["category"] = payload.category
            if payload.is_favorite is not None:
                kwargs["is_favorite"] = payload.is_favorite
            if payload.totp_secret is not None:
                kwargs["totp_secret"] = payload.totp_secret
            if payload.tags is not None:
                kwargs["tags"] = payload.tags

            svc.update_secret(original_name=name, **kwargs)
        except KeyError:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Secret '{name}' not found",
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            )
        activity_logger.info(
            "Secret updated: device_id=%s client_ip=%s name=%r",
            device_id, _client_ip(request), payload.name or name,
        )
        return {"status": "updated", "name": payload.name or name}

    @api_router.delete("/api/v1/secrets/{name}")
    def delete_secret(
        name: str,
        request: Request,
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        try:
            svc.delete_secret(name)
        except KeyError:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Secret '{name}' not found",
            )
        activity_logger.info(
            "Secret deleted: device_id=%s client_ip=%s name=%r",
            device_id, _client_ip(request), name,
        )
        return {"status": "deleted", "name": name}

    # TOTP Calculation Endpoint
    @api_router.get("/api/v1/totp/{name}")
    def get_totp(
        name: str,
        _session: str = Depends(require_session),
    ):
        secret = svc.get_secret(name)
        if not secret:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Secret '{name}' not found",
            )
        totp_secret = secret.get_totp_secret()
        if not totp_secret:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No TOTP secret configured for '{name}'",
            )
        try:
            totp_info = TotpService.generate_totp(totp_secret)
            return totp_info
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to generate TOTP: {exc}",
            )

    # Bundled MCP Endpoint (protected by the same device gatekeeper + v2 E2E + session auth)
    @api_router.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        _session: str = Depends(require_session),
        device_id: str = Depends(get_current_device_id),
    ):
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            )
        result = handle_mcp_request(
            body,
            service=svc,
            device_id=device_id,
            client_ip=_client_ip(request),
        )
        if result is None:
            return Response(status_code=status.HTTP_202_ACCEPTED)
        return JSONResponse(content=result)

    # Mount routes on root and on subpath prefix if provided
    # Static Files and HTML Dashboard routes
    static_dir = Path(__file__).parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @api_router.get("/")
    def serve_dashboard():
        index_file = static_dir / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return {"status": "ok", "app": "Simple Credential Manager"}

    @api_router.get("/style.css")
    def serve_style():
        f = static_dir / "style.css"
        if f.exists():
            return FileResponse(f, media_type="text/css")
        raise HTTPException(status_code=404)

    @api_router.get("/app.js")
    def serve_js():
        f = static_dir / "app.js"
        if f.exists():
            return FileResponse(f, media_type="application/javascript")
        raise HTTPException(status_code=404)

    @api_router.get("/favicon.ico")
    def serve_favicon():
        return Response(status_code=204)

    @api_router.get("/enroll")
    def serve_enrollment():
        if not svc.is_initialized():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Vault is not initialized. Please set up the master password on the server first.",
            )
        index_file = static_dir / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return {"status": "enrollment_page_placeholder"}

    @api_router.get("/healthz")
    def healthz():
        return {"status": "ok"}

    app.include_router(api_router)
    if normalized_prefix:
        app.include_router(api_router, prefix=normalized_prefix)

    # Device Gatekeeper Middleware
    @app.middleware("http")
    async def device_gatekeeper(request: Request, call_next):
        path = request.url.path

        # If mounted behind root_path, subpath prefix, or reverse-proxy X-Forwarded-Prefix
        subpath = path
        effective_prefix = normalized_prefix
        forwarded_prefix = request.headers.get("X-Forwarded-Prefix", "").rstrip("/")
        if forwarded_prefix and subpath.startswith(forwarded_prefix):
            effective_prefix = forwarded_prefix

        if effective_prefix and subpath.startswith(effective_prefix):
            subpath = subpath[len(effective_prefix):] or "/"

        # If request has X-Forwarded-Prefix, rewrite scope['path'] to stripped subpath so router matches
        if forwarded_prefix and path.startswith(forwarded_prefix):
            request.scope["path"] = subpath

        exempt_prefixes = (
            "/healthz",
            "/style.css",
            "/app.js",
            "/favicon.ico",
            "/enroll",
            "/api/v1/devices/server-key",
            "/api/v1/devices/enroll",
            "/api/v1/devices/status",
            "/docs",
            "/openapi.json",
            "/static/",
            "/vendor/",
        )
        exempt_exact = (
            "/",
            "/healthz",
            "/style.css",
            "/app.js",
            "/favicon.ico",
            "/enroll",
            "/api/v1/devices/server-key",
            "/api/v1/devices/enroll",
            "/api/v1/devices/status",
            "/docs",
            "/openapi.json",
        )

        is_exempt = subpath in exempt_exact or any(subpath.startswith(p) for p in exempt_prefixes)

        v2_ctx = None
        if not is_exempt:
            transport_version = request.headers.get("X-Transport-Version", "")
            device_id = request.headers.get("X-Device-Id", "")
            client_ip = request.client.host if request.client else "unknown"

            # v2 X25519 bidirectional E2E encrypted request
            if transport_version == str(TRANSPORT_VERSION_V2) and device_id:
                ts = request.headers.get("X-Timestamp", "")
                nonce = request.headers.get("X-Nonce", "")
                if not is_timestamp_valid(ts) or not nonce:
                    logger.warning(
                        "Device gatekeeper rejected v2 %s %s from %s: device_id=%s stale/missing timestamp or nonce.",
                        request.method, path, client_ip, device_id,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )
                cache_key = f"{device_id}:{nonce}"
                if replay_cache.contains(cache_key):
                    logger.warning(
                        "Device gatekeeper rejected v2 %s %s from %s: device_id=%s replayed nonce.",
                        request.method, path, client_ip, device_id,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )
                record = reg.get_device_by_id(device_id)
                if not record or record.get("status") != "APPROVED":
                    dev_status = str(record.get("status", "UNKNOWN")).upper() if record else "UNKNOWN"
                    fp = record.get("fingerprint", "") if record else ""
                    logger.warning(
                        "Device gatekeeper rejected v2 %s %s from %s: device_id=%s status=%s fingerprint=%s.",
                        request.method, path, client_ip, device_id, dev_status, fp,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )
                client_pub = record.get("public_key")
                if not isinstance(client_pub, str) or not client_pub:
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )
                server_priv = keys.get_private_key()
                c2s_aad = build_aad(V2_DIRECTION_C2S, request.method, subpath, device_id, ts, nonce)

                body_bytes = await request.body()
                if request.method in ("POST", "PUT", "PATCH") and body_bytes:
                    try:
                        payload = json.loads(body_bytes.decode("utf-8"))
                        if not is_v2_envelope(payload):
                            raise ValueError("Expected v2 encrypted envelope")
                        decrypted_data = decrypt_envelope(
                            payload, server_priv, client_pub, c2s_aad, V2_DIRECTION_C2S
                        )
                    except Exception:
                        logger.warning(
                            "Device gatekeeper rejected v2 %s %s from %s: device_id=%s invalid envelope/AAD/tag.",
                            request.method, path, client_ip, device_id,
                        )
                        return JSONResponse(
                            status_code=status.HTTP_404_NOT_FOUND,
                            content={"detail": "Service unavailable"},
                        )
                    if isinstance(decrypted_data, dict) and "_scm_session_token" in decrypted_data:
                        request.state.v2_session_token = decrypted_data.pop("_scm_session_token")
                    new_body = json.dumps(decrypted_data).encode("utf-8")
                    request._body = new_body
                    if hasattr(request, "_json"):
                        delattr(request, "_json")

                    async def receive():
                        return {"type": "http.request", "body": new_body, "more_body": False}

                    request._receive = receive
                else:
                    proof = request.headers.get("X-Request-Proof", "")
                    if not verify_request_proof(proof, server_priv, client_pub, c2s_aad):
                        logger.warning(
                            "Device gatekeeper rejected v2 %s %s from %s: device_id=%s invalid X-Request-Proof.",
                            request.method, path, client_ip, device_id,
                        )
                        return JSONResponse(
                            status_code=status.HTTP_404_NOT_FOUND,
                            content={"detail": "Service unavailable"},
                        )
                    # Optional encrypted session envelope for empty-body v2 requests (GET/DELETE)
                    session_env_hdr = request.headers.get("X-Session-Envelope", "")
                    if session_env_hdr:
                        try:
                            session_env = json.loads(session_env_hdr)
                            session_data = decrypt_envelope(
                                session_env, server_priv, client_pub, c2s_aad, V2_DIRECTION_C2S
                            )
                            if isinstance(session_data, dict) and isinstance(session_data.get("session_token"), str):
                                request.state.v2_session_token = session_data["session_token"]
                        except Exception:
                            return JSONResponse(
                                status_code=status.HTTP_404_NOT_FOUND,
                                content={"detail": "Service unavailable"},
                            )

                # Record nonce ONLY after AEAD verification succeeds (prevents DoS cache poisoning).
                replay_cache.add(cache_key)
                request.state.v2_device_id = device_id
                v2_ctx = (server_priv, client_pub, device_id, ts, nonce)
            else:
                device_token = request.headers.get("X-Device-Token")
                if not device_token:
                    logger.warning(
                        "Device gatekeeper rejected %s %s from %s: missing X-Device-Token/X-Device-Id. "
                        "Enroll the device using /enroll?secret=... and approve it on the server host.",
                        request.method,
                        path,
                        client_ip,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )
                if not reg.is_device_approved(device_token):
                    try:
                        record = reg.get_device_by_token(device_token)
                    except Exception:
                        record = None
                    if isinstance(record, dict):
                        device_status = str(record.get("status", "UNKNOWN")).upper()
                        fingerprint = record.get("fingerprint", "")
                        dev_id = record.get("device_id", "")
                        approve_hint = fingerprint or dev_id
                        logger.warning(
                            "Device gatekeeper rejected %s %s from %s: device_id=%s "
                            "status=%s fingerprint=%s. Approve on the server host with "
                            "'scm server devices approve %s'.",
                            request.method,
                            path,
                            client_ip,
                            dev_id,
                            device_status,
                            fingerprint,
                            approve_hint,
                        )
                    else:
                        logger.warning(
                            "Device gatekeeper rejected %s %s from %s: unrecognized, revoked, "
                            "or unapproved X-Device-Token.",
                            request.method,
                            path,
                            client_ip,
                        )
                    return JSONResponse(
                        status_code=status.HTTP_404_NOT_FOUND,
                        content={"detail": "Service unavailable"},
                    )

        # Legacy v1 Transport Payload Decryption for POST/PUT/PATCH requests
        if v2_ctx is None and request.method in ("POST", "PUT", "PATCH"):
            body_bytes = await request.body()
            if body_bytes:
                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                    if isinstance(payload, dict) and "iv" in payload and "ciphertext" in payload:
                        device_token = request.headers.get("X-Device-Token")
                        if not device_token:
                            return JSONResponse(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                content={"detail": "Device token required for encrypted payload"},
                            )
                        try:
                            decrypted_data = decrypt_payload(payload, device_token)
                        except Exception:
                            return JSONResponse(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                content={"detail": "Failed to decrypt transport payload: invalid or malformed data"},
                            )
                        if isinstance(decrypted_data, (dict, list)):
                            new_body = json.dumps(decrypted_data).encode("utf-8")
                        elif isinstance(decrypted_data, str):
                            new_body = decrypted_data.encode("utf-8")
                        else:
                            new_body = json.dumps(decrypted_data).encode("utf-8")

                        request._body = new_body
                        if hasattr(request, "_json"):
                            delattr(request, "_json")

                        async def receive():
                            return {"type": "http.request", "body": new_body, "more_body": False}

                        request._receive = receive
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass

        response = await call_next(request)

        # Encrypt outgoing JSON response for authenticated v2 requests
        if v2_ctx is not None:
            content_type = response.headers.get("content-type", "")
            if "application/json" in content_type:
                resp_body = b""
                async for chunk in response.body_iterator:
                    resp_body += chunk
                try:
                    resp_data = json.loads(resp_body.decode("utf-8")) if resp_body else {}
                except (json.JSONDecodeError, UnicodeDecodeError):
                    resp_data = {}
                server_priv, client_pub, device_id, ts, nonce = v2_ctx
                s2c_aad = build_aad(V2_DIRECTION_S2C, request.method, subpath, device_id, ts, nonce)
                encrypted = encrypt_envelope(resp_data, server_priv, client_pub, s2c_aad, V2_DIRECTION_S2C)
                headers = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower() not in ("content-length", "content-type", "set-cookie")
                }
                headers["X-Transport-Version"] = str(TRANSPORT_VERSION_V2)
                return JSONResponse(
                    content=encrypted,
                    status_code=response.status_code,
                    headers=headers,
                )

        return response

    return app
