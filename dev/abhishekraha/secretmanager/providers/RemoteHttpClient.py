import json
import os
import stat
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

import httpx

from dev.abhishekraha.secretmanager.config.SecretManagerConfig import APP_CONFIG_DIR
from dev.abhishekraha.secretmanager.server.TransportCrypto import (
    TRANSPORT_VERSION_V2,
    V2_DIRECTION_C2S,
    V2_DIRECTION_S2C,
    build_aad,
    compute_key_fingerprint,
    create_request_proof,
    decrypt_envelope,
    decrypt_payload,
    encrypt_envelope,
    encrypt_payload,
    generate_nonce,
    generate_x25519_keypair,
    is_v2_envelope,
    validate_x25519_public_key,
)
from dev.abhishekraha.secretmanager.utils.SecureBuffer import zero_buffer


class RemoteHttpClient:
    """
    HTTP transport client for SCM remote server mode.
    Uses v2 X25519 bidirectional AES-256-GCM payload encryption with mutual
    fingerprint pinning, replay protection (timestamp + nonce), and AAD binding.
    Retains read-only compatibility for legacy v1 token configs.
    """

    def __init__(
        self,
        server_url: str = "http://127.0.0.1:8080",
        config_path: Optional[Union[str, Path]] = None,
        timeout: float = 10.0,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.timeout = timeout
        if config_path is not None:
            self.config_path = Path(config_path)
        else:
            self.config_path = APP_CONFIG_DIR / "remote_client.json"

        self.device_id: str = ""
        self.device_token: str = ""  # Legacy v1 only (empty for v2 X25519 clients)
        self.client_private_key: str = ""
        self.client_public_key: str = ""
        self.server_public_key: str = ""
        self.server_fingerprint: str = ""
        self.fingerprint: str = ""
        self.device_name: str = ""
        self._load_config()

    def _load_config(self) -> None:
        if not self.config_path.exists():
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    if "server_url" in data and not self.server_url:
                        self.server_url = data["server_url"].rstrip("/")
                    self.device_id = data.get("device_id", "")
                    self.device_token = data.get("device_token", "")
                    self.client_private_key = data.get("client_private_key", "")
                    self.client_public_key = data.get("client_public_key", "")
                    self.server_public_key = data.get("server_public_key", "")
                    self.server_fingerprint = data.get("server_fingerprint", "")
                    self.fingerprint = data.get("fingerprint", "")
                    self.device_name = data.get("device_name", "")
        except (OSError, json.JSONDecodeError):
            pass

    def save_config(self) -> None:
        """Persists client config to disk with strict 0600 user-only permissions."""
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.config_path.with_suffix(".tmp")
        payload = {
            "server_url": self.server_url,
            "device_id": self.device_id,
            "fingerprint": self.fingerprint,
            "device_name": self.device_name,
        }
        if self.uses_v2_transport():
            payload["protocol_version"] = TRANSPORT_VERSION_V2
            payload["client_private_key"] = self.client_private_key
            payload["client_public_key"] = self.client_public_key
            payload["server_public_key"] = self.server_public_key
            payload["server_fingerprint"] = self.server_fingerprint
        elif self.device_token:
            payload["device_token"] = self.device_token

        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())

        if os.name == "posix":
            try:
                os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass

        os.replace(tmp_path, self.config_path)

        if os.name == "posix":
            try:
                os.chmod(self.config_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass

    def uses_v2_transport(self) -> bool:
        """Returns True when this client has X25519 v2 keys configured."""
        return bool(self.client_private_key and self.client_public_key and self.server_public_key)

    def is_enrolled(self) -> bool:
        """Returns True if device credentials (v2 keypair + pin, or legacy v1 token) are present."""
        if not self.device_id:
            return False
        return self.uses_v2_transport() or bool(self.device_token)

    def _build_url(self, endpoint: str) -> str:
        base = self.server_url.rstrip("/")
        rel = endpoint.lstrip("/")
        return f"{base}/{rel}"

    def _endpoint_subpath(self, endpoint: str) -> str:
        parsed = urlsplit(endpoint)
        path = parsed.path or "/"
        return path if path.startswith("/") else f"/{path}"

    def fetch_server_key(self) -> dict:
        """Fetches the server's X25519 public key and verifies against any existing pin."""
        url = self._build_url("/api/v1/devices/server-key")
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(url)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Failed to connect to remote server: {exc}") from exc

        if not resp.is_success:
            raise RuntimeError(f"Failed to fetch server key ({resp.status_code}): {resp.text}")

        data = resp.json()
        server_pub = data.get("public_key", "")
        validate_x25519_public_key(server_pub)
        computed_fp = compute_key_fingerprint(server_pub)
        data["fingerprint"] = computed_fp

        # Fail closed if already pinned to a different server public key (MITM protection).
        if self.server_public_key and self.server_public_key != server_pub:
            raise PermissionError(
                "Server public key mismatch! Expected pinned fingerprint "
                f"{self.server_fingerprint[:16]}... but server presented {computed_fp[:16]}.... "
                "Refusing to connect (possible MITM or rotated server key)."
            )
        return data

    def verify_pinned_server_key(self) -> bool:
        """Verifies the live server's X25519 key still matches our pinned key."""
        if not self.server_public_key:
            return True
        self.fetch_server_key()
        return True

    def enroll_device(
        self,
        enrollment_token: str,
        device_name: str,
        expected_server_fingerprint: Optional[str] = None,
    ) -> dict:
        """
        Registers this client with the SCM server using an X25519 keypair generated locally.
        Only the client PUBLIC key is sent to the server; the private key never leaves disk.
        Verifies and pins the server's X25519 public key fingerprint.
        """
        priv_b64, pub_b64 = generate_x25519_keypair()
        client_fp = compute_key_fingerprint(pub_b64)

        url = self._build_url(f"/api/v1/devices/enroll?secret={enrollment_token}")
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(
                    url,
                    json={
                        "device_name": device_name,
                        "client_public_key": pub_b64,
                    },
                )
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Failed to connect to remote server: {exc}") from exc

        if not resp.is_success:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            if resp.status_code == 403:
                raise PermissionError(f"Enrollment rejected: {detail}")
            raise RuntimeError(f"Enrollment failed ({resp.status_code}): {detail}")

        data = resp.json()
        server_pub = data.get("server_public_key", "")
        if server_pub:
            validate_x25519_public_key(server_pub)
            server_fp = compute_key_fingerprint(server_pub)
            if expected_server_fingerprint and server_fp != expected_server_fingerprint:
                raise PermissionError(
                    "Server fingerprint mismatch during enrollment! Refusing to trust this server."
                )
            self.client_private_key = priv_b64
            self.client_public_key = pub_b64
            self.server_public_key = server_pub
            self.server_fingerprint = server_fp
            self.device_token = ""
            self.fingerprint = data.get("fingerprint") or client_fp
        else:
            # Fallback if talking to a legacy v1 server.
            self.device_token = data.get("device_token", "")
            self.fingerprint = data.get("fingerprint", "")

        self.device_id = data.get("device_id", "")
        self.device_name = device_name
        self.save_config()
        return data

    def _build_v2_request(
        self,
        method: str,
        endpoint: str,
        json_payload: Optional[dict] = None,
        session_token: Optional[str] = None,
    ) -> Tuple[dict, Optional[dict], bytes]:
        subpath = self._endpoint_subpath(endpoint)
        ts = str(int(time.time()))
        nonce = generate_nonce()
        c2s_aad = build_aad(V2_DIRECTION_C2S, method, subpath, self.device_id, ts, nonce)
        s2c_aad = build_aad(V2_DIRECTION_S2C, method, subpath, self.device_id, ts, nonce)

        headers: Dict[str, str] = {
            "X-Device-Id": self.device_id,
            "X-Transport-Version": str(TRANSPORT_VERSION_V2),
            "X-Timestamp": ts,
            "X-Nonce": nonce,
        }

        body: Optional[dict] = None
        if json_payload is not None:
            headers["Content-Type"] = "application/json"
            wire_payload = dict(json_payload)
            if session_token:
                # Keep session token inside the encrypted v2 body (never in cleartext headers).
                wire_payload["_scm_session_token"] = session_token
            body = encrypt_envelope(
                wire_payload,
                self.client_private_key,
                self.server_public_key,
                c2s_aad,
                V2_DIRECTION_C2S,
            )
        else:
            headers["X-Request-Proof"] = create_request_proof(
                self.client_private_key,
                self.server_public_key,
                c2s_aad,
            )
            if session_token:
                # Encrypt session token inside X-Session-Envelope for GET/DELETE (never cleartext).
                session_env = encrypt_envelope(
                    {"session_token": session_token},
                    self.client_private_key,
                    self.server_public_key,
                    c2s_aad,
                    V2_DIRECTION_C2S,
                )
                headers["X-Session-Envelope"] = json.dumps(session_env, separators=(",", ":"))
        return headers, body, s2c_aad

    def check_device_status(self) -> dict:
        """Checks if the enrolled device has been approved by the host administrator."""
        if not self.uses_v2_transport() and not self.device_token:
            return {"approved": False, "status": "UNENROLLED"}
        url = self._build_url("/api/v1/devices/status")
        s2c_aad: Optional[bytes] = None
        if self.uses_v2_transport():
            headers, _, s2c_aad = self._build_v2_request("GET", "/api/v1/devices/status")
        else:
            headers = {"X-Device-Token": self.device_token}

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(url, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Failed to connect to remote server: {exc}") from exc

        if resp.is_success:
            try:
                data = resp.json()
            except Exception:
                return {"approved": False, "status": "UNKNOWN"}
            if s2c_aad is not None and is_v2_envelope(data):
                try:
                    data = decrypt_envelope(
                        data,
                        self.client_private_key,
                        self.server_public_key,
                        s2c_aad,
                        V2_DIRECTION_S2C,
                    )
                except Exception:
                    return {"approved": False, "status": "UNKNOWN"}
            return data if isinstance(data, dict) else {"approved": False, "status": "UNKNOWN"}
        return {"approved": False, "status": "UNKNOWN"}

    def _process_response(
        self,
        resp: httpx.Response,
        endpoint: str,
        s2c_aad: Optional[bytes] = None,
    ) -> Any:
        if resp.status_code == 404:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            if detail == "Service unavailable":
                raise PermissionError(
                    "Device not approved by the server. Enroll and approve this device on the server host."
                )
            raise KeyError(detail)

        try:
            resp_data = resp.json()
        except Exception:
            resp_data = resp.text

        # Decrypt v2 encrypted response envelope before checking status codes (errors are encrypted too).
        if s2c_aad is not None:
            if is_v2_envelope(resp_data):
                resp_data = decrypt_envelope(
                    resp_data,
                    self.client_private_key,
                    self.server_public_key,
                    s2c_aad,
                    V2_DIRECTION_S2C,
                )
            elif resp.is_success and not endpoint.startswith("/healthz"):
                raise PermissionError(
                    "Refusing unencrypted response from server on a v2 E2E protected endpoint."
                )

        if not resp.is_success:
            if isinstance(resp_data, dict):
                detail = resp_data.get("detail", str(resp_data))
                err_data = resp_data
            else:
                detail = str(resp_data)
                err_data = {}

            if resp.status_code == 401:
                if endpoint.endswith("/unlock"):
                    return err_data
                raise PermissionError(f"Unauthorized: {detail}")
            if resp.status_code == 400:
                raise ValueError(detail)
            resp.raise_for_status()

        # Legacy v1 encrypted response handling
        if (
            s2c_aad is None
            and isinstance(resp_data, dict)
            and "iv" in resp_data
            and "ciphertext" in resp_data
        ):
            if not self.device_token:
                raise ValueError("Cannot decrypt server response without device token")
            return decrypt_payload(resp_data, self.device_token)

        return resp_data

    def post_encrypted(
        self,
        endpoint: str,
        json_payload: dict,
        session_token: Optional[str] = None,
    ) -> Union[dict, list, Any]:
        """
        Encrypts payload using v2 X25519 AES-256-GCM (or legacy v1 token if configured),
        dispatches POST, decrypts response, and zeroes intermediate sensitive memory.
        """
        url = self._build_url(endpoint)
        s2c_aad: Optional[bytes] = None
        if self.uses_v2_transport():
            headers, body, s2c_aad = self._build_v2_request(
                "POST", endpoint, json_payload=json_payload, session_token=session_token
            )
        else:
            headers = {"Content-Type": "application/json"}
            if self.device_token:
                headers["X-Device-Token"] = self.device_token
            if session_token:
                headers["X-Session-Token"] = session_token
            body = encrypt_payload(json_payload, self.device_token) if self.device_token else json_payload

        if isinstance(json_payload, dict) and "password" in json_payload:
            pwd = json_payload.get("password")
            if isinstance(pwd, str):
                buf = bytearray(pwd.encode("utf-8"))
                zero_buffer(buf)

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=body, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Remote server unreachable: {exc}") from exc

        return self._process_response(resp, endpoint, s2c_aad=s2c_aad)

    def put_encrypted(
        self,
        endpoint: str,
        json_payload: dict,
        session_token: Optional[str] = None,
    ) -> Union[dict, list, Any]:
        """
        Encrypts payload using v2 X25519 AES-256-GCM (or legacy v1 token if configured),
        dispatches PUT, and decrypts response.
        """
        url = self._build_url(endpoint)
        s2c_aad: Optional[bytes] = None
        if self.uses_v2_transport():
            headers, body, s2c_aad = self._build_v2_request(
                "PUT", endpoint, json_payload=json_payload, session_token=session_token
            )
        else:
            headers = {"Content-Type": "application/json"}
            if self.device_token:
                headers["X-Device-Token"] = self.device_token
            if session_token:
                headers["X-Session-Token"] = session_token
            body = encrypt_payload(json_payload, self.device_token) if self.device_token else json_payload

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.put(url, json=body, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Remote server unreachable: {exc}") from exc

        return self._process_response(resp, endpoint, s2c_aad=s2c_aad)

    def get(
        self,
        endpoint: str,
        params: Optional[dict] = None,
        session_token: Optional[str] = None,
    ) -> Union[dict, list, Any]:
        """Dispatches GET request with v2 proof header (or legacy v1 header) and decrypts response."""
        url = self._build_url(endpoint)
        s2c_aad: Optional[bytes] = None
        if self.uses_v2_transport() and not endpoint.startswith("/healthz"):
            headers, _, s2c_aad = self._build_v2_request(
                "GET", endpoint, json_payload=None, session_token=session_token
            )
        else:
            headers = {}
            if self.device_token:
                headers["X-Device-Token"] = self.device_token
            if session_token:
                headers["X-Session-Token"] = session_token

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(url, params=params, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Remote server unreachable: {exc}") from exc

        return self._process_response(resp, endpoint, s2c_aad=s2c_aad)

    def delete(
        self,
        endpoint: str,
        session_token: Optional[str] = None,
    ) -> Union[dict, list, Any]:
        """Dispatches DELETE request with v2 proof header (or legacy v1 header) and decrypts response."""
        url = self._build_url(endpoint)
        s2c_aad: Optional[bytes] = None
        if self.uses_v2_transport():
            headers, _, s2c_aad = self._build_v2_request(
                "DELETE", endpoint, json_payload=None, session_token=session_token
            )
        else:
            headers = {}
            if self.device_token:
                headers["X-Device-Token"] = self.device_token
            if session_token:
                headers["X-Session-Token"] = session_token

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.delete(url, headers=headers)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ConnectionError(f"Remote server unreachable: {exc}") from exc

        return self._process_response(resp, endpoint, s2c_aad=s2c_aad)
