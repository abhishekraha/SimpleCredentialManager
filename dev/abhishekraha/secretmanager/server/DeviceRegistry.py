import hashlib
import json
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Optional, Union

from dev.abhishekraha.secretmanager.config.SecretManagerConfig import APP_CONFIG_DIR
from dev.abhishekraha.secretmanager.server.TransportCrypto import (
    compute_key_fingerprint,
    validate_x25519_public_key,
)

ENROLLMENT_TOKEN_TTL_SECONDS = 2 * 60 * 60  # 2 hours
ENROLLMENT_TOKEN_AUDIT_RETENTION_SECONDS = 24 * 60 * 60  # retain hashed tombstones 24h for logs only


class DeviceRegistry:
    """Manages out-of-band device whitelist and enrollment tokens for SCM Server Mode."""

    def __init__(self, storage_path: Optional[Union[str, Path]] = None):
        if storage_path is not None:
            self._storage_path = Path(storage_path)
        else:
            self._storage_path = APP_CONFIG_DIR / "devices.json"
        self._ensure_storage()

    def _ensure_storage(self) -> None:
        if not self._storage_path.exists():
            self._storage_path.parent.mkdir(parents=True, exist_ok=True)
            initial_data = {
                "enrollment_token": "",
                "devices": {}
            }
            self._write_data(initial_data)

    def _read_data(self) -> dict:
        if not self._storage_path.exists():
            return {"enrollment_token": "", "devices": {}}
        try:
            with open(self._storage_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {"enrollment_token": "", "devices": {}}

    def _write_data(self, data: dict) -> None:
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._storage_path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self._storage_path)

    @staticmethod
    def _compute_fingerprint(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _is_token_expired_data(self, data: dict, now: Optional[float] = None) -> bool:
        token = data.get("enrollment_token")
        if not token:
            return True
        created_at = data.get("enrollment_token_created_at")
        if created_at is None:
            # Legacy tokens without a timestamp stay valid until rotated or next explicit expiry check.
            return False
        current = time.time() if now is None else now
        try:
            return (current - float(created_at)) >= ENROLLMENT_TOKEN_TTL_SECONDS
        except (TypeError, ValueError):
            return True

    def is_enrollment_token_expired(self, now: Optional[float] = None) -> bool:
        """Returns True if the stored enrollment token is missing or older than 2 hours."""
        return self._is_token_expired_data(self._read_data(), now=now)

    def get_enrollment_token_remaining_seconds(self, now: Optional[float] = None) -> Optional[int]:
        """Returns remaining validity seconds for the current enrollment token, or None if no timestamp."""
        data = self._read_data()
        if not data.get("enrollment_token"):
            return 0
        created_at = data.get("enrollment_token_created_at")
        if created_at is None:
            return None
        current = time.time() if now is None else now
        try:
            remaining = int(ENROLLMENT_TOKEN_TTL_SECONDS - (current - float(created_at)))
        except (TypeError, ValueError):
            return 0
        return max(0, remaining)

    def _prune_tokens_locked(self, data: dict, now: float) -> list:
        """Drops hashed token tombstones older than the 24h audit retention window."""
        raw_pool = data.get("enrollment_tokens", [])
        if not isinstance(raw_pool, list):
            return []
        cutoff = now - ENROLLMENT_TOKEN_AUDIT_RETENTION_SECONDS
        kept = []
        for entry in raw_pool:
            if not isinstance(entry, dict):
                continue
            expires_at = entry.get("expires_at")
            used_at = entry.get("used_at")
            if entry.get("used"):
                try:
                    if used_at is not None and float(used_at) <= cutoff:
                        continue
                except (TypeError, ValueError):
                    continue
            else:
                try:
                    if expires_at is not None and float(expires_at) <= cutoff:
                        continue
                except (TypeError, ValueError):
                    continue
            kept.append(entry)
        data["enrollment_tokens"] = kept
        return kept

    def issue_enrollment_token(self, ttl_seconds: int = ENROLLMENT_TOKEN_TTL_SECONDS) -> str:
        """Issues a brand-new unique single-use enrollment token with a 2-hour TTL.

        Safe to call multiple times concurrently (e.g., 5 users requesting access at once):
        each call adds an independent token entry (stored only as a SHA-256 hash) without
        invalidating previously issued unused tokens.
        """
        now = time.time()
        new_token = secrets.token_urlsafe(32)
        token_hash = self._compute_fingerprint(new_token)

        data = self._read_data()
        pool = self._prune_tokens_locked(data, now)
        pool.append(
            {
                "token_hash": token_hash,
                "created_at": now,
                "expires_at": now + ttl_seconds,
                "used": False,
            }
        )
        data["enrollment_tokens"] = pool
        self._write_data(data)
        return new_token

    def consume_enrollment_token(self, candidate: str, now: Optional[float] = None) -> tuple[bool, str]:
        """Validates and consumes a single-use enrollment token from the pool (or legacy slot).

        Returns (ok, internal_reason). Retains hashed tombstones for 24h so server host logs
        can distinguish ALREADY_USED vs EXPIRED vs UNKNOWN without exposing raw tokens or
        leaking token state to external HTTP callers.
        """
        if not candidate:
            return False, "UNKNOWN"
        current = time.time() if now is None else now
        candidate_hash = self._compute_fingerprint(candidate)
        token_fp = candidate_hash[:12]
        data = self._read_data()

        # 1. Check multi-user token pool first (matches by SHA-256 hash)
        raw_pool = data.get("enrollment_tokens", [])
        if isinstance(raw_pool, list):
            for entry in raw_pool:
                if not isinstance(entry, dict):
                    continue
                if entry.get("token_hash") == candidate_hash:
                    if entry.get("used"):
                        return False, f"ALREADY_USED token_fp={token_fp}"
                    try:
                        if entry.get("expires_at") is not None and float(entry["expires_at"]) <= current:
                            self._prune_tokens_locked(data, current)
                            self._write_data(data)
                            return False, f"EXPIRED token_fp={token_fp}"
                    except (TypeError, ValueError):
                        return False, "UNKNOWN"
                    entry["used"] = True
                    entry["used_at"] = current
                    self._prune_tokens_locked(data, current)
                    self._write_data(data)
                    return True, "ok"

        # 2. Legacy single-token fallback (for backwards compatibility)
        legacy_token = data.get("enrollment_token")
        if legacy_token and candidate == legacy_token:
            if self._is_token_expired_data(data, now=current):
                data["enrollment_token"] = ""
                data.pop("enrollment_token_created_at", None)
                self._write_data(data)
                return False, f"EXPIRED token_fp={token_fp}"
            data["enrollment_token"] = ""
            data.pop("enrollment_token_created_at", None)
            self._write_data(data)
            return True, "ok"

        return False, "UNKNOWN"

    def count_active_enrollment_tokens(self, now: Optional[float] = None) -> int:
        """Returns the number of unused, unexpired tokens currently in the pool."""
        current = time.time() if now is None else now
        data = self._read_data()
        pool = self._prune_tokens_locked(data, current)
        active = 0
        for entry in pool:
            if entry.get("used"):
                continue
            expires_at = entry.get("expires_at")
            try:
                if expires_at is not None and float(expires_at) > current:
                    active += 1
            except (TypeError, ValueError):
                continue
        return active

    def get_or_create_enrollment_token(self, rotate_if_expired: bool = True) -> str:
        """Retrieves existing legacy enrollment token, or generates a fresh one if missing or expired."""
        data = self._read_data()
        token = data.get("enrollment_token")
        if not token or (rotate_if_expired and self._is_token_expired_data(data)):
            token = secrets.token_urlsafe(32)
            data["enrollment_token"] = token
            data["enrollment_token_created_at"] = time.time()
            self._write_data(data)
        return token

    def rotate_enrollment_token(self) -> str:
        """Generates, saves, and returns a new enrollment token with a fresh 2-hour TTL."""
        data = self._read_data()
        new_token = secrets.token_urlsafe(32)
        data["enrollment_token"] = new_token
        data["enrollment_token_created_at"] = time.time()
        self._write_data(data)
        return new_token

    def request_enrollment(
        self,
        device_name: str,
        client_ip: str = "",
        client_public_key: Optional[str] = None,
    ) -> dict:
        """Requests enrollment for a new device, setting status to PENDING.

        When client_public_key is provided (v2 X25519), validates it, computes
        fingerprint = SHA-256(public_key), stores ONLY the public key (no raw token),
        and returns the public record.

        When client_public_key is omitted (legacy v1), generates a device_token
        and returns it once to the caller.
        """
        device_id = f"dev-{uuid.uuid4().hex[:8]}"
        now_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())

        if client_public_key is not None:
            validate_x25519_public_key(client_public_key)
            fingerprint = compute_key_fingerprint(client_public_key)
            data = self._read_data()
            devices = data.setdefault("devices", {})
            # If the exact public key already has a PENDING record, return it.
            for record in devices.values():
                if record.get("fingerprint") == fingerprint and record.get("status") == "PENDING":
                    return dict(record)
            device_record = {
                "device_id": device_id,
                "device_name": device_name,
                "client_ip": client_ip,
                "public_key": client_public_key,
                "fingerprint": fingerprint,
                "protocol_version": 2,
                "status": "PENDING",
                "created_at": now_iso,
                "updated_at": now_iso,
            }
            devices[device_id] = device_record
            self._write_data(data)
            return dict(device_record)

        device_token = secrets.token_hex(32)
        fingerprint = self._compute_fingerprint(device_token)

        device_record = {
            "device_id": device_id,
            "device_name": device_name,
            "client_ip": client_ip,
            "fingerprint": fingerprint,
            "status": "PENDING",
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        data = self._read_data()
        if "devices" not in data:
            data["devices"] = {}

        data["devices"][device_id] = device_record
        self._write_data(data)

        # Return full details to caller
        res = dict(device_record)
        res["device_token"] = device_token
        return res

    def list_devices(self) -> list[dict]:
        """Returns list of all registered devices."""
        data = self._read_data()
        devices = data.get("devices", {})
        return list(devices.values())

    def approve_device(self, fingerprint_or_id: str) -> bool:
        """Approves a device identified by device_id or fingerprint."""
        data = self._read_data()
        devices = data.get("devices", {})

        target_id = None
        for dev_id, record in devices.items():
            if dev_id == fingerprint_or_id or record.get("fingerprint") == fingerprint_or_id:
                target_id = dev_id
                break

        if not target_id:
            return False

        devices[target_id]["status"] = "APPROVED"
        devices[target_id]["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        self._write_data(data)
        return True

    def revoke_device(self, fingerprint_or_id: str) -> bool:
        """Revokes a device identified by device_id or fingerprint."""
        data = self._read_data()
        devices = data.get("devices", {})

        target_id = None
        for dev_id, record in devices.items():
            if dev_id == fingerprint_or_id or record.get("fingerprint") == fingerprint_or_id:
                target_id = dev_id
                break

        if not target_id:
            return False

        devices[target_id]["status"] = "REVOKED"
        devices[target_id]["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        self._write_data(data)
        return True

    def get_device_by_token(self, device_token: str) -> Optional[dict]:
        """
        Returns the public device record matching a client device token, without
        exposing the raw token. Returns None for missing/unknown tokens.
        """
        if not device_token:
            return None
        fingerprint = self._compute_fingerprint(device_token)
        data = self._read_data()
        devices = data.get("devices", {})

        for record in devices.values():
            if record.get("fingerprint") == fingerprint:
                return dict(record)
        return None

    def is_device_approved(self, device_token: str) -> bool:
        """Checks if the device corresponding to device_token has status APPROVED."""
        record = self.get_device_by_token(device_token)
        return bool(record and record.get("status") == "APPROVED")

    def get_device_by_id(self, device_id: str) -> Optional[dict]:
        """Returns the public device record matching device_id, or None."""
        if not device_id:
            return None
        data = self._read_data()
        record = data.get("devices", {}).get(device_id)
        return dict(record) if isinstance(record, dict) else None

    def get_device_public_key(self, device_id: str) -> Optional[str]:
        """Returns the base64 X25519 public key for a v2 device, or None."""
        record = self.get_device_by_id(device_id)
        if not record:
            return None
        pub = record.get("public_key")
        return pub if isinstance(pub, str) and pub.strip() else None

    def is_device_id_approved(self, device_id: str) -> bool:
        """Checks if the device identified by device_id has status APPROVED."""
        record = self.get_device_by_id(device_id)
        return bool(record and record.get("status") == "APPROVED")
