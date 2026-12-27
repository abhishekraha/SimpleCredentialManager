import base64
import hashlib
import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from dev.abhishekraha.secretmanager.config.SecretManagerConfig import SERVER_KEY_FILE


# ==============================================================================
# v1 Legacy Token-Based Transport Helpers (retained for transition compatibility)
# ==============================================================================

TRANSPORT_SALT = b"scm-transport-v1"
TRANSPORT_INFO = b"scm-payload-encryption-v1"
KEY_LENGTH = 32  # 256 bits for AES-256-GCM
NONCE_LENGTH = 12  # standard 12-byte (96-bit) nonce for AES-GCM


def derive_transport_key(device_token: str) -> bytes:
    """
    Derives a 32-byte Transport Encryption Key (TEK) from device_token using HKDF.
    HKDF(algorithm=hashes.SHA256(), length=32, salt=b"scm-transport-v1", info=b"scm-payload-encryption-v1")
    """
    if not isinstance(device_token, str):
        raise TypeError(f"device_token must be a string, got {type(device_token).__name__}")
    if not device_token.strip():
        raise ValueError("device_token must not be empty")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=TRANSPORT_SALT,
        info=TRANSPORT_INFO,
    )
    return hkdf.derive(device_token.encode("utf-8"))


def encrypt_payload(data: Union[dict, list, str], device_token: str) -> dict:
    """
    Encrypts arbitrary data (dict, list, or str) using AES-256-GCM and the derived transport key.
    Returns:
        dict: {"iv": "<base64 12-byte nonce>", "ciphertext": "<base64 ciphertext+tag>"}
    """
    key = derive_transport_key(device_token)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)

    if isinstance(data, (dict, list)):
        payload_bytes = json.dumps(data, separators=(",", ":")).encode("utf-8")
    elif isinstance(data, str):
        payload_bytes = json.dumps(data).encode("utf-8")
    else:
        payload_bytes = json.dumps(data).encode("utf-8")

    ciphertext = aesgcm.encrypt(nonce, payload_bytes, None)

    return {
        "iv": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_payload(payload_dict: dict, device_token: str) -> Union[dict, list, str, Any]:
    """
    Decrypts a payload dict {"iv": ..., "ciphertext": ...} using AES-256-GCM and the derived transport key.
    Returns parsed JSON object or string.
    """
    if not isinstance(payload_dict, dict):
        raise ValueError("payload_dict must be a dictionary containing 'iv' and 'ciphertext'")

    if "iv" not in payload_dict or "ciphertext" not in payload_dict:
        raise ValueError("payload_dict missing 'iv' or 'ciphertext' keys")

    iv_str = payload_dict["iv"]
    ct_str = payload_dict["ciphertext"]

    if not isinstance(iv_str, str) or not isinstance(ct_str, str):
        raise ValueError("'iv' and 'ciphertext' must be base64-encoded strings")

    try:
        nonce = base64.b64decode(iv_str.encode("ascii"), validate=True)
        ciphertext = base64.b64decode(ct_str.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Failed to base64 decode iv or ciphertext: {exc}") from exc

    key = derive_transport_key(device_token)
    aesgcm = AESGCM(key)

    decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)

    try:
        return json.loads(decrypted_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return decrypted_bytes.decode("utf-8")


# ==============================================================================
# v2 X25519 Bidirectional E2E Transport Encryption (MCP-ready)
# ==============================================================================

TRANSPORT_VERSION_V2 = 2
V2_SALT = b"scm-transport-v2"
V2_DIRECTION_C2S = "c2s"
V2_DIRECTION_S2C = "s2c"
_V2_DIRECTION_INFO = {
    V2_DIRECTION_C2S: b"scm-c2s-v2",
    V2_DIRECTION_S2C: b"scm-s2c-v2",
}
X25519_KEY_LENGTH = 32
DEFAULT_TIMESTAMP_WINDOW_SECONDS = 60
DEFAULT_REPLAY_TTL_SECONDS = 120
DEFAULT_REPLAY_MAX_ENTRIES = 10000
REQUEST_NONCE_LENGTH = 16


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode_exact(encoded: str, expected_len: int, label: str) -> bytes:
    if not isinstance(encoded, str) or not encoded.strip():
        raise ValueError(f"{label} must be a non-empty base64 string")
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"{label} is not valid base64: {exc}") from exc
    if len(raw) != expected_len:
        raise ValueError(f"{label} must be {expected_len} bytes, got {len(raw)}")
    return raw


def generate_x25519_keypair() -> Tuple[str, str]:
    """Generates a new X25519 keypair and returns (private_key_b64, public_key_b64)."""
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64encode(priv_bytes), _b64encode(pub_bytes)


def validate_x25519_public_key(public_key_b64: str) -> bytes:
    """Validates and returns the raw 32-byte X25519 public key."""
    raw = _b64decode_exact(public_key_b64, X25519_KEY_LENGTH, "public_key")
    # Confirm cryptography accepts these bytes as a valid X25519 public key.
    X25519PublicKey.from_public_bytes(raw)
    return raw


def compute_key_fingerprint(public_key_b64: str) -> str:
    """Computes the SHA-256 hex fingerprint of a base64-encoded raw 32-byte X25519 public key."""
    raw = validate_x25519_public_key(public_key_b64)
    return hashlib.sha256(raw).hexdigest()


def derive_directional_key(
    private_key_b64: str,
    peer_public_key_b64: str,
    direction: str,
) -> bytes:
    """
    Performs X25519 key agreement and derives a 32-byte directional AES-256-GCM key via HKDF-SHA256.
    Separate info labels for 'c2s' and 's2c' prevent reflection attacks.
    """
    if direction not in _V2_DIRECTION_INFO:
        raise ValueError(f"direction must be 'c2s' or 's2c', got {direction!r}")
    priv_bytes = _b64decode_exact(private_key_b64, X25519_KEY_LENGTH, "private_key")
    peer_pub_bytes = validate_x25519_public_key(peer_public_key_b64)

    priv_key = X25519PrivateKey.from_private_bytes(priv_bytes)
    peer_pub_key = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared_secret = priv_key.exchange(peer_pub_key)

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=V2_SALT,
        info=_V2_DIRECTION_INFO[direction],
    )
    return hkdf.derive(shared_secret)


def build_aad(
    direction: str,
    method: str,
    subpath: str,
    device_id: str,
    timestamp: Union[str, int],
    nonce: str,
) -> bytes:
    """Builds canonical Associated Data (AAD) binding direction, method, path, device, time, and nonce."""
    norm_method = method.upper().strip()
    norm_path = subpath if subpath.startswith("/") else f"/{subpath}"
    return f"v2|{direction}|{norm_method}|{norm_path}|{device_id}|{timestamp}|{nonce}".encode(
        "utf-8"
    )


def generate_nonce() -> str:
    """Generates a 16-byte random request nonce encoded as base64."""
    return _b64encode(os.urandom(REQUEST_NONCE_LENGTH))


def is_timestamp_valid(
    timestamp_str: Union[str, int, None],
    max_skew_seconds: int = DEFAULT_TIMESTAMP_WINDOW_SECONDS,
    now: Optional[float] = None,
) -> bool:
    """Returns True if timestamp is an integer Unix epoch within max_skew_seconds of now."""
    if timestamp_str is None:
        return False
    try:
        ts = int(str(timestamp_str).strip())
    except (ValueError, TypeError):
        return False
    current = time.time() if now is None else now
    return abs(current - ts) <= max_skew_seconds


def encrypt_envelope(
    data: Any,
    private_key_b64: str,
    peer_public_key_b64: str,
    aad: bytes,
    direction: str,
) -> Dict[str, Any]:
    """
    Encrypts a JSON-serializable payload with AES-256-GCM under the directional X25519 key.
    Returns {"v": 2, "iv": "<b64>", "ciphertext": "<b64>"}.
    """
    key = derive_directional_key(private_key_b64, peer_public_key_b64, direction)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)
    payload_bytes = json.dumps(data, separators=(",", ":")).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, payload_bytes, aad)
    return {
        "v": TRANSPORT_VERSION_V2,
        "iv": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
    }


def decrypt_envelope(
    envelope: dict,
    private_key_b64: str,
    peer_public_key_b64: str,
    aad: bytes,
    direction: str,
) -> Any:
    """
    Decrypts a v2 envelope {"v": 2, "iv": "<b64>", "ciphertext": "<b64>"} using AES-256-GCM + AAD.
    Raises ValueError or cryptography.exceptions.InvalidTag on any mismatch.
    """
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a dictionary")
    if envelope.get("v") != TRANSPORT_VERSION_V2:
        raise ValueError("envelope must have v=2")
    iv_str = envelope.get("iv")
    ct_str = envelope.get("ciphertext")
    if not isinstance(iv_str, str) or not isinstance(ct_str, str):
        raise ValueError("envelope missing string 'iv' or 'ciphertext'")

    nonce = _b64decode_exact(iv_str, NONCE_LENGTH, "iv")
    try:
        ciphertext = base64.b64decode(ct_str.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Failed to base64 decode ciphertext: {exc}") from exc

    key = derive_directional_key(private_key_b64, peer_public_key_b64, direction)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))


def create_request_proof(
    private_key_b64: str,
    peer_public_key_b64: str,
    aad: bytes,
) -> str:
    """
    Creates a compact authenticated proof header for empty-body requests (GET/DELETE).
    Encodes iv (12 bytes) + AES-256-GCM(empty, aad) (16-byte tag) as base64.
    """
    key = derive_directional_key(private_key_b64, peer_public_key_b64, V2_DIRECTION_C2S)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)
    tag = aesgcm.encrypt(nonce, b"", aad)
    return _b64encode(nonce + tag)


def verify_request_proof(
    proof_b64: str,
    private_key_b64: str,
    peer_public_key_b64: str,
    aad: bytes,
) -> bool:
    """Verifies an X-Request-Proof header against the expected AAD and peer X25519 key."""
    if not isinstance(proof_b64, str) or not proof_b64.strip():
        return False
    try:
        raw = base64.b64decode(proof_b64.encode("ascii"), validate=True)
        if len(raw) != NONCE_LENGTH + 16:
            return False
        nonce = raw[:NONCE_LENGTH]
        tag = raw[NONCE_LENGTH:]
        key = derive_directional_key(private_key_b64, peer_public_key_b64, V2_DIRECTION_C2S)
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, tag, aad)
        return plaintext == b""
    except Exception:
        return False


def is_v2_envelope(payload: Any) -> bool:
    """Returns True if payload looks like a v2 encrypted envelope."""
    return (
        isinstance(payload, dict)
        and payload.get("v") == TRANSPORT_VERSION_V2
        and isinstance(payload.get("iv"), str)
        and isinstance(payload.get("ciphertext"), str)
    )


class ReplayCache:
    """
    Thread-safe bounded replay cache for request nonces.
    Call contains() before verification and add() only AFTER AEAD verification succeeds
    to avoid unauthenticated cache poisoning.
    """

    def __init__(
        self,
        ttl_seconds: int = DEFAULT_REPLAY_TTL_SECONDS,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._entries: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for k in expired:
            del self._entries[k]
        if len(self._entries) > self._max_entries:
            # Drop oldest expiring entries first.
            overflow = len(self._entries) - self._max_entries
            for k, _ in sorted(self._entries.items(), key=lambda item: item[1])[:overflow]:
                del self._entries[k]

    def contains(self, cache_key: str, now: Optional[float] = None) -> bool:
        current = time.time() if now is None else now
        with self._lock:
            self._prune_locked(current)
            exp = self._entries.get(cache_key)
            return exp is not None and exp > current

    def add(self, cache_key: str, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        with self._lock:
            self._prune_locked(current)
            self._entries[cache_key] = current + self._ttl


class ServerKeyManager:
    """Manages persistent static X25519 keypair for SCM Server Mode (0600 on POSIX)."""

    def __init__(self, key_path: Optional[Union[str, Path]] = None) -> None:
        if key_path is not None:
            self._key_path = Path(key_path)
        else:
            self._key_path = SERVER_KEY_FILE

    @property
    def key_path(self) -> Path:
        return self._key_path

    def _write_keypair(self, priv_b64: str, pub_b64: str) -> dict:
        fingerprint = compute_key_fingerprint(pub_b64)
        data = {
            "version": TRANSPORT_VERSION_V2,
            "algorithm": "X25519",
            "private_key": priv_b64,
            "public_key": pub_b64,
            "fingerprint": fingerprint,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        }
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._key_path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            try:
                os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        os.replace(tmp_path, self._key_path)
        if os.name == "posix":
            try:
                os.chmod(self._key_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        return data

    def load_or_create_keypair(self) -> dict:
        """Loads existing server X25519 keypair or generates and saves a new one."""
        if self._key_path.exists():
            try:
                with open(self._key_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if (
                    isinstance(data, dict)
                    and isinstance(data.get("private_key"), str)
                    and isinstance(data.get("public_key"), str)
                ):
                    validate_x25519_public_key(data["public_key"])
                    if not data.get("fingerprint"):
                        data["fingerprint"] = compute_key_fingerprint(data["public_key"])
                    return data
            except (OSError, json.JSONDecodeError, ValueError):
                pass
        return self.rotate_keypair()

    def rotate_keypair(self) -> dict:
        """Generates, persists, and returns a brand-new server X25519 keypair."""
        priv_b64, pub_b64 = generate_x25519_keypair()
        return self._write_keypair(priv_b64, pub_b64)

    def get_public_key(self) -> str:
        return self.load_or_create_keypair()["public_key"]

    def get_private_key(self) -> str:
        return self.load_or_create_keypair()["private_key"]

    def get_fingerprint(self) -> str:
        return self.load_or_create_keypair()["fingerprint"]


# ==============================================================================
# Ephemeral Per-Session Forward Secrecy Helpers (X25519 hybrid handshake)
# ==============================================================================

V2_EPHEMERAL_SALT = b"scm-transport-ephemeral-v2"


def derive_hybrid_session_key(
    static_private_key_b64: str,
    peer_static_public_key_b64: str,
    ephemeral_private_key_b64: str,
    peer_ephemeral_public_key_b64: str,
    direction: str,
) -> bytes:
    """
    Combines a static-static X25519 shared secret with an ephemeral-ephemeral X25519
    shared secret via HKDF-SHA256 to provide per-session forward secrecy (PFS).
    Even if a long-term static private key is compromised later, past sessions remain
    undecryptable once ephemeral keys are discarded from RAM.
    """
    if direction not in _V2_DIRECTION_INFO:
        raise ValueError(f"direction must be 'c2s' or 's2c', got {direction!r}")

    static_priv = X25519PrivateKey.from_private_bytes(
        _b64decode_exact(static_private_key_b64, X25519_KEY_LENGTH, "static_private_key")
    )
    peer_static_pub = X25519PublicKey.from_public_bytes(
        validate_x25519_public_key(peer_static_public_key_b64)
    )
    eph_priv = X25519PrivateKey.from_private_bytes(
        _b64decode_exact(ephemeral_private_key_b64, X25519_KEY_LENGTH, "ephemeral_private_key")
    )
    peer_eph_pub = X25519PublicKey.from_public_bytes(
        validate_x25519_public_key(peer_ephemeral_public_key_b64)
    )

    static_shared = static_priv.exchange(peer_static_pub)
    eph_shared = eph_priv.exchange(peer_eph_pub)

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=V2_EPHEMERAL_SALT,
        info=_V2_DIRECTION_INFO[direction],
    )
    return hkdf.derive(static_shared + eph_shared)


def encrypt_ephemeral_envelope(
    data: Any,
    static_private_key_b64: str,
    peer_static_public_key_b64: str,
    ephemeral_private_key_b64: str,
    peer_ephemeral_public_key_b64: str,
    aad: bytes,
    direction: str,
) -> Dict[str, Any]:
    """Encrypts a JSON payload using the forward-secret hybrid X25519 session key."""
    key = derive_hybrid_session_key(
        static_private_key_b64,
        peer_static_public_key_b64,
        ephemeral_private_key_b64,
        peer_ephemeral_public_key_b64,
        direction,
    )
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)
    payload_bytes = json.dumps(data, separators=(",", ":")).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, payload_bytes, aad)
    return {
        "v": TRANSPORT_VERSION_V2,
        "pfs": True,
        "iv": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
    }


def decrypt_ephemeral_envelope(
    envelope: dict,
    static_private_key_b64: str,
    peer_static_public_key_b64: str,
    ephemeral_private_key_b64: str,
    peer_ephemeral_public_key_b64: str,
    aad: bytes,
    direction: str,
) -> Any:
    """Decrypts a forward-secret hybrid X25519 envelope with mandatory AAD verification."""
    if not isinstance(envelope, dict) or envelope.get("v") != TRANSPORT_VERSION_V2:
        raise ValueError("envelope must be a dict with v=2")
    nonce = _b64decode_exact(envelope.get("iv", ""), NONCE_LENGTH, "iv")
    try:
        ciphertext = base64.b64decode(str(envelope.get("ciphertext", "")).encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"Failed to base64 decode ciphertext: {exc}") from exc
    key = derive_hybrid_session_key(
        static_private_key_b64,
        peer_static_public_key_b64,
        ephemeral_private_key_b64,
        peer_ephemeral_public_key_b64,
        direction,
    )
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    return json.loads(plaintext.decode("utf-8"))
