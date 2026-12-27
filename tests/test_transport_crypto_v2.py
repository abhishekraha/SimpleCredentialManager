import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from dev.abhishekraha.secretmanager.core.SecretManagerService import SecretManagerService
from dev.abhishekraha.secretmanager.providers.RemoteHttpClient import RemoteHttpClient
from dev.abhishekraha.secretmanager.server.DeviceRegistry import DeviceRegistry
from dev.abhishekraha.secretmanager.server.ServerApp import create_app
from dev.abhishekraha.secretmanager.server.SessionManager import ServerSessionManager
from dev.abhishekraha.secretmanager.server.TransportCrypto import (
    ReplayCache,
    ServerKeyManager,
    TRANSPORT_VERSION_V2,
    V2_DIRECTION_C2S,
    V2_DIRECTION_S2C,
    build_aad,
    compute_key_fingerprint,
    create_request_proof,
    decrypt_envelope,
    encrypt_envelope,
    generate_nonce,
    generate_x25519_keypair,
    is_timestamp_valid,
    is_v2_envelope,
    validate_x25519_public_key,
    verify_request_proof,
)


class _DummyVaultService:
    """Minimal in-memory vault service for testing ServerApp v2 transport end-to-end."""

    def __init__(self):
        self._initialized = True
        self._unlocked = False
        self._secrets = {}

    def initialize(self):
        return self._initialized

    def is_initialized(self):
        return self._initialized

    def is_unlocked(self):
        return self._unlocked

    def authenticate(self, password):
        if password == "TestMaster!234":
            self._unlocked = True
            return True, "ok"
        return False, "Invalid master password"

    def lock_vault(self):
        self._unlocked = False

    def get_secret_records(self, filter_text=""):
        return list(self._secrets.values())

    def get_secret(self, name):
        return self._secrets.get(name)

    def add_secret(self, name, username="", password="", url="", comments="", category="login", is_favorite=False, totp_secret=None, tags=None):
        from dev.abhishekraha.secretmanager.model.Secret import Secret
        self._secrets[name] = Secret(
            name=name,
            username=username,
            password=password,
            url=url,
            comments=comments,
            category=category,
            is_favorite=is_favorite,
            totp_secret=totp_secret,
            tags=tags or [],
        )

    def delete_secret(self, name):
        self._secrets.pop(name, None)

    def record_secret_view(self, name):
        pass

    def record_secret_listing(self, count, filter_applied=False):
        pass


class TestTransportCryptoV2(unittest.TestCase):
    def test_keypair_validation_and_fingerprint(self):
        priv, pub = generate_x25519_keypair()
        raw = validate_x25519_public_key(pub)
        self.assertEqual(len(raw), 32)
        fp = compute_key_fingerprint(pub)
        self.assertEqual(len(fp), 64)
        self.assertEqual(fp, compute_key_fingerprint(pub))
        self.assertNotEqual(priv, pub)

        with self.assertRaises(ValueError):
            validate_x25519_public_key("not-valid-base64!!!")
        with self.assertRaises(ValueError):
            validate_x25519_public_key("AAAA")  # wrong byte length

    def test_directional_envelope_roundtrip_and_reflection_block(self):
        c_priv, c_pub = generate_x25519_keypair()
        s_priv, s_pub = generate_x25519_keypair()
        nonce = generate_nonce()
        c2s_aad = build_aad(V2_DIRECTION_C2S, "POST", "/api/v1/secrets", "dev-abc", 1700000000, nonce)
        s2c_aad = build_aad(V2_DIRECTION_S2C, "POST", "/api/v1/secrets", "dev-abc", 1700000000, nonce)

        payload = {"name": "github", "password": "super-secret-value"}
        env = encrypt_envelope(payload, c_priv, s_pub, c2s_aad, V2_DIRECTION_C2S)
        self.assertTrue(is_v2_envelope(env))
        self.assertNotIn("super-secret-value", json.dumps(env))

        decrypted = decrypt_envelope(env, s_priv, c_pub, c2s_aad, V2_DIRECTION_C2S)
        self.assertEqual(decrypted, payload)

        # Reflection attack: trying to decrypt a c2s envelope as s2c must fail.
        with self.assertRaises(InvalidTag):
            decrypt_envelope(env, c_priv, s_pub, s2c_aad, V2_DIRECTION_S2C)

        # Tampered path in AAD must fail.
        bad_aad = build_aad(V2_DIRECTION_C2S, "POST", "/api/v1/other", "dev-abc", 1700000000, nonce)
        with self.assertRaises(InvalidTag):
            decrypt_envelope(env, s_priv, c_pub, bad_aad, V2_DIRECTION_C2S)

    def test_request_proof_and_timestamp_validation(self):
        c_priv, c_pub = generate_x25519_keypair()
        s_priv, s_pub = generate_x25519_keypair()
        nonce = generate_nonce()
        aad = build_aad(V2_DIRECTION_C2S, "GET", "/api/v1/secrets", "dev-123", 1700000000, nonce)
        proof = create_request_proof(c_priv, s_pub, aad)

        self.assertTrue(verify_request_proof(proof, s_priv, c_pub, aad))
        bad_aad = build_aad(V2_DIRECTION_C2S, "DELETE", "/api/v1/secrets", "dev-123", 1700000000, nonce)
        self.assertFalse(verify_request_proof(proof, s_priv, c_pub, bad_aad))
        self.assertFalse(verify_request_proof("bad-proof", s_priv, c_pub, aad))

        self.assertTrue(is_timestamp_valid("1000", max_skew_seconds=60, now=1050))
        self.assertFalse(is_timestamp_valid("1000", max_skew_seconds=60, now=1061))
        self.assertFalse(is_timestamp_valid("not-an-int", max_skew_seconds=60, now=1000))

    def test_replay_cache_and_server_key_manager(self):
        cache = ReplayCache(ttl_seconds=10, max_entries=2)
        self.assertFalse(cache.contains("k1", now=100))
        cache.add("k1", now=100)
        self.assertTrue(cache.contains("k1", now=105))
        self.assertFalse(cache.contains("k1", now=111))  # expired

        cache.add("a", now=200)
        cache.add("b", now=201)
        cache.add("c", now=202)
        self.assertFalse(cache.contains("a", now=202))  # evicted by max_entries
        self.assertTrue(cache.contains("c", now=202))

        with tempfile.TemporaryDirectory() as tmp:
            mgr = ServerKeyManager(Path(tmp) / "server_key.json")
            first = mgr.load_or_create_keypair()
            reloaded = mgr.load_or_create_keypair()
            self.assertEqual(first["fingerprint"], reloaded["fingerprint"])
            self.assertEqual(first["public_key"], reloaded["public_key"])

            rotated = mgr.rotate_keypair()
            self.assertNotEqual(first["fingerprint"], rotated["fingerprint"])
            self.assertEqual(mgr.get_fingerprint(), rotated["fingerprint"])

    def test_server_v2_bidirectional_e2e_and_replay_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            reg = DeviceRegistry(storage_path=tmp_path / "devices.json")
            key_mgr = ServerKeyManager(key_path=tmp_path / "server_key.json")
            svc = _DummyVaultService()
            sess_mgr = ServerSessionManager(service=svc)
            app = create_app(service=svc, registry=reg, session_manager=sess_mgr, key_manager=key_mgr)
            tc = TestClient(app)

            # 1. Server key endpoint is unauthenticated and returns X25519 key + fingerprint.
            sk_resp = tc.get("/api/v1/devices/server-key")
            self.assertEqual(sk_resp.status_code, 200)
            sk = sk_resp.json()
            self.assertEqual(sk["protocol_version"], TRANSPORT_VERSION_V2)
            self.assertEqual(sk["fingerprint"], key_mgr.get_fingerprint())

            # 2. Client generates X25519 keypair and enrolls with public key only.
            c_priv, c_pub = generate_x25519_keypair()
            secret = reg.get_or_create_enrollment_token()
            enroll_resp = tc.post(
                f"/api/v1/devices/enroll?secret={secret}",
                json={"device_name": "E2E Laptop", "client_public_key": c_pub},
            )
            self.assertEqual(enroll_resp.status_code, 202)
            edata = enroll_resp.json()
            device_id = edata["device_id"]
            self.assertNotIn("device_token", edata)
            self.assertEqual(edata["server_fingerprint"], key_mgr.get_fingerprint())
            # Single-use enrollment secret must have auto-rotated after enrollment.
            self.assertNotEqual(reg.get_or_create_enrollment_token(rotate_if_expired=False), secret)
            # devices.json must contain no private key or token.
            raw_devices = (tmp_path / "devices.json").read_text(encoding="utf-8")
            self.assertNotIn("device_token", raw_devices)
            self.assertNotIn(c_priv, raw_devices)

            # 3. Approve device on host.
            self.assertTrue(reg.approve_device(edata["fingerprint"]))

            # 4. Unlock vault with v2 encrypted request & encrypted response.
            import time as _time
            ts = str(int(_time.time()))
            nonce = generate_nonce()
            c2s_aad = build_aad(V2_DIRECTION_C2S, "POST", "/api/v1/auth/unlock", device_id, ts, nonce)
            s2c_aad = build_aad(V2_DIRECTION_S2C, "POST", "/api/v1/auth/unlock", device_id, ts, nonce)
            enc_body = encrypt_envelope(
                {"password": "TestMaster!234"}, c_priv, sk["public_key"], c2s_aad, V2_DIRECTION_C2S
            )
            headers = {
                "X-Device-Id": device_id,
                "X-Transport-Version": "2",
                "X-Timestamp": ts,
                "X-Nonce": nonce,
            }
            unlock_resp = tc.post("/api/v1/auth/unlock", json=enc_body, headers=headers)
            self.assertEqual(unlock_resp.status_code, 200)
            self.assertEqual(unlock_resp.headers.get("x-transport-version"), "2")
            # v2 responses must NEVER leak session token in cleartext Set-Cookie header.
            self.assertNotIn("set-cookie", {k.lower() for k in unlock_resp.headers.keys()})
            unlock_env = unlock_resp.json()
            self.assertTrue(is_v2_envelope(unlock_env))
            # Plaintext session token must NOT appear on the wire.
            unlock_data = decrypt_envelope(unlock_env, c_priv, sk["public_key"], s2c_aad, V2_DIRECTION_S2C)
            self.assertTrue(unlock_data.get("unlocked"))
            session_token = unlock_data["token"]
            self.assertNotIn(session_token, unlock_resp.text)

            # 5. Replay attack on exact same captured request must return 404.
            replay_resp = tc.post("/api/v1/auth/unlock", json=enc_body, headers=headers)
            self.assertEqual(replay_resp.status_code, 404)
            self.assertEqual(replay_resp.json(), {"detail": "Service unavailable"})

            # 6. Add secret and verify GET /api/v1/secrets works with encrypted X-Session-Envelope
            #    and returns encrypted response (no plaintext token or secret on the wire).
            svc.add_secret(name="prod-db", username="admin", password="ultra-secret-password-99")
            ts2 = str(int(_time.time()))
            nonce2 = generate_nonce()
            c2s_get = build_aad(V2_DIRECTION_C2S, "GET", "/api/v1/secrets", device_id, ts2, nonce2)
            s2c_get = build_aad(V2_DIRECTION_S2C, "GET", "/api/v1/secrets", device_id, ts2, nonce2)
            sess_env = encrypt_envelope(
                {"session_token": session_token}, c_priv, sk["public_key"], c2s_get, V2_DIRECTION_C2S
            )
            get_headers = {
                "X-Device-Id": device_id,
                "X-Transport-Version": "2",
                "X-Timestamp": ts2,
                "X-Nonce": nonce2,
                "X-Request-Proof": create_request_proof(c_priv, sk["public_key"], c2s_get),
                "X-Session-Envelope": json.dumps(sess_env, separators=(",", ":")),
            }
            self.assertNotIn(session_token, get_headers["X-Session-Envelope"])
            list_resp = tc.get("/api/v1/secrets", headers=get_headers)
            self.assertEqual(list_resp.status_code, 200)
            self.assertNotIn("prod-db", list_resp.text)
            self.assertNotIn("ultra-secret-password-99", list_resp.text)
            list_data = decrypt_envelope(list_resp.json(), c_priv, sk["public_key"], s2c_get, V2_DIRECTION_S2C)
            self.assertEqual(list_data[0]["name"], "prod-db")
            # Lazy secret fetching: list endpoint must return metadata ONLY (no password or totp_secret).
            self.assertNotIn("password", list_data[0])
            self.assertNotIn("totp_secret", list_data[0])
            self.assertIn("has_totp", list_data[0])

            # Fetching individual secret by name returns the full encrypted record on demand.
            ts_one = str(int(_time.time()))
            nonce_one = generate_nonce()
            c2s_one = build_aad(V2_DIRECTION_C2S, "GET", "/api/v1/secrets/prod-db", device_id, ts_one, nonce_one)
            s2c_one = build_aad(V2_DIRECTION_S2C, "GET", "/api/v1/secrets/prod-db", device_id, ts_one, nonce_one)
            sess_one = encrypt_envelope(
                {"session_token": session_token}, c_priv, sk["public_key"], c2s_one, V2_DIRECTION_C2S
            )
            one_resp = tc.get(
                "/api/v1/secrets/prod-db",
                headers={
                    "X-Device-Id": device_id,
                    "X-Transport-Version": "2",
                    "X-Timestamp": ts_one,
                    "X-Nonce": nonce_one,
                    "X-Request-Proof": create_request_proof(c_priv, sk["public_key"], c2s_one),
                    "X-Session-Envelope": json.dumps(sess_one, separators=(",", ":")),
                },
            )
            self.assertEqual(one_resp.status_code, 200)
            self.assertNotIn("ultra-secret-password-99", one_resp.text)
            one_data = decrypt_envelope(one_resp.json(), c_priv, sk["public_key"], s2c_one, V2_DIRECTION_S2C)
            self.assertEqual(one_data["password"], "ultra-secret-password-99")

            # 6b. Session token stolen and replayed from a DIFFERENT approved device must be rejected (401).
            c2_priv, c2_pub = generate_x25519_keypair()
            sec2 = reg.get_or_create_enrollment_token()
            enr2 = tc.post(
                f"/api/v1/devices/enroll?secret={sec2}",
                json={"device_name": "Other Laptop", "client_public_key": c2_pub},
            ).json()
            self.assertTrue(reg.approve_device(enr2["fingerprint"]))
            dev2_id = enr2["device_id"]
            ts_stolen = str(int(_time.time()))
            nonce_stolen = generate_nonce()
            c2s_stolen = build_aad(V2_DIRECTION_C2S, "GET", "/api/v1/secrets", dev2_id, ts_stolen, nonce_stolen)
            stolen_env = encrypt_envelope(
                {"session_token": session_token}, c2_priv, sk["public_key"], c2s_stolen, V2_DIRECTION_C2S
            )
            stolen_resp = tc.get(
                "/api/v1/secrets",
                headers={
                    "X-Device-Id": dev2_id,
                    "X-Transport-Version": "2",
                    "X-Timestamp": ts_stolen,
                    "X-Nonce": nonce_stolen,
                    "X-Request-Proof": create_request_proof(c2_priv, sk["public_key"], c2s_stolen),
                    "X-Session-Envelope": json.dumps(stolen_env, separators=(",", ":")),
                },
            )
            self.assertEqual(stolen_resp.status_code, 401)

            # 7. Revoking device immediately blocks access with 404.
            self.assertTrue(reg.revoke_device(device_id))
            ts3 = str(int(_time.time()))
            nonce3 = generate_nonce()
            c2s_rev = build_aad(V2_DIRECTION_C2S, "GET", "/api/v1/secrets", device_id, ts3, nonce3)
            rev_headers = {
                "X-Device-Id": device_id,
                "X-Transport-Version": "2",
                "X-Timestamp": ts3,
                "X-Nonce": nonce3,
                "X-Request-Proof": create_request_proof(c_priv, sk["public_key"], c2s_rev),
                "X-Session-Token": session_token,
            }
            rev_resp = tc.get("/api/v1/secrets", headers=rev_headers)
            self.assertEqual(rev_resp.status_code, 404)

    def test_remote_http_client_fails_closed_on_server_key_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = RemoteHttpClient(
                server_url="http://192.0.2.10:8080",
                config_path=Path(tmp) / "remote_client.json",
            )
            _, pub1 = generate_x25519_keypair()
            _, pub2 = generate_x25519_keypair()
            priv_c, pub_c = generate_x25519_keypair()
            client.device_id = "dev-test"
            client.client_private_key = priv_c
            client.client_public_key = pub_c
            client.server_public_key = pub1
            client.server_fingerprint = compute_key_fingerprint(pub1)

            class _FakeResp:
                is_success = True
                status_code = 200
                text = ""
                def json(self):
                    return {"public_key": pub2, "fingerprint": compute_key_fingerprint(pub2)}

            with patch("httpx.Client") as mock_http:
                mock_http.return_value.__enter__.return_value.get.return_value = _FakeResp()
                with self.assertRaises(PermissionError) as ctx:
                    client.fetch_server_key()
                self.assertIn("Server public key mismatch", str(ctx.exception))

    def test_ephemeral_hybrid_forward_secrecy_envelope(self):
        from dev.abhishekraha.secretmanager.server.TransportCrypto import (
            encrypt_ephemeral_envelope,
            decrypt_ephemeral_envelope,
        )

        cs_priv, cs_pub = generate_x25519_keypair()
        ss_priv, ss_pub = generate_x25519_keypair()
        ce_priv, ce_pub = generate_x25519_keypair()
        se_priv, se_pub = generate_x25519_keypair()
        nonce = generate_nonce()
        aad = build_aad(V2_DIRECTION_C2S, "POST", "/api/v1/secrets", "dev-pfs", 1700000000, nonce)

        payload = {"name": "pfs-secret", "password": "ephemeral-protected-value"}
        env = encrypt_ephemeral_envelope(payload, cs_priv, ss_pub, ce_priv, se_pub, aad, V2_DIRECTION_C2S)
        self.assertTrue(env.get("pfs"))
        self.assertNotIn("ephemeral-protected-value", json.dumps(env))

        dec = decrypt_ephemeral_envelope(env, ss_priv, cs_pub, se_priv, ce_pub, aad, V2_DIRECTION_C2S)
        self.assertEqual(dec, payload)

        # Wrong ephemeral key must fail even when static keys are valid (forward secrecy guarantee).
        _, wrong_eph_pub = generate_x25519_keypair()
        with self.assertRaises(InvalidTag):
            decrypt_ephemeral_envelope(env, ss_priv, cs_pub, se_priv, wrong_eph_pub, aad, V2_DIRECTION_C2S)

    def test_vendored_js_bundle_python_interop(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime unavailable")

        bundle = Path("dev/abhishekraha/secretmanager/server/static/vendor/scm-crypto-v2.bundle.js")
        self.assertTrue(bundle.exists())

        s_priv, s_pub = generate_x25519_keypair()
        nonce = generate_nonce()
        ts = "1700000000"
        dev_id = "dev-jsinterop"
        c2s_aad = build_aad(V2_DIRECTION_C2S, "POST", "/api/v1/secrets", dev_id, ts, nonce)
        s2c_aad = build_aad(V2_DIRECTION_S2C, "POST", "/api/v1/secrets", dev_id, ts, nonce)

        js_enc = (
            f"const fs=require('fs');eval(fs.readFileSync('{bundle.as_posix()}','utf8'));"
            f"const C=globalThis.SCMTransportCryptoV2;"
            f"const kp=C.generateX25519Keypair();"
            f"const fp=C.computeKeyFingerprint(kp.publicKey);"
            f"const aad=C.buildAad('c2s','POST','/api/v1/secrets','{dev_id}','{ts}','{nonce}');"
            f"const env=C.encryptEnvelope({{k:'v'}},kp.privateKey,'{s_pub}',aad,'c2s');"
            f"console.log(JSON.stringify({{priv:kp.privateKey,pub:kp.publicKey,fp,env}}));"
        )
        data = json.loads(subprocess.check_output([node, "-e", js_enc], text=True))
        self.assertEqual(compute_key_fingerprint(data["pub"]), data["fp"])
        self.assertEqual(decrypt_envelope(data["env"], s_priv, data["pub"], c2s_aad, V2_DIRECTION_C2S), {"k": "v"})

        s2c_env = encrypt_envelope({"ok": True}, s_priv, data["pub"], s2c_aad, V2_DIRECTION_S2C)
        js_dec = (
            f"const fs=require('fs');eval(fs.readFileSync('{bundle.as_posix()}','utf8'));"
            f"const C=globalThis.SCMTransportCryptoV2;"
            f"const aad=C.buildAad('s2c','POST','/api/v1/secrets','{dev_id}','{ts}','{nonce}');"
            f"console.log(JSON.stringify(C.decryptEnvelope({json.dumps(s2c_env)},'{data['priv']}','{s_pub}',aad,'s2c')));"
        )
        self.assertEqual(json.loads(subprocess.check_output([node, "-e", js_dec], text=True)), {"ok": True})


if __name__ == "__main__":
    unittest.main()
