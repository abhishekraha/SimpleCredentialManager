import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from dev.abhishekraha.secretmanager.model.Secret import Secret
from dev.abhishekraha.secretmanager.server.DeviceRegistry import DeviceRegistry
from dev.abhishekraha.secretmanager.server.ServerApp import create_app
from dev.abhishekraha.secretmanager.server.SessionManager import ServerSessionManager
from dev.abhishekraha.secretmanager.server.TransportCrypto import (
    ServerKeyManager,
    V2_DIRECTION_C2S,
    V2_DIRECTION_S2C,
    build_aad,
    decrypt_envelope,
    encrypt_envelope,
    generate_nonce,
    generate_x25519_keypair,
)


class _DummyMcpVaultService:
    def __init__(self):
        self._unlocked = False
        self._secrets = {
            "ci-token": Secret(
                name="ci-token",
                username="bot",
                password="allowed-secret-value-123",
                url="https://ci.example.com",
                category="api_key",
                totp_secret="JBSWY3DPEHPK3PXP",
                tags=["mcp-allowed", "ci"],
            ),
            "bank-login": Secret(
                name="bank-login",
                username="alice",
                password="top-secret-bank-password",
                url="https://bank.example.com",
                category="login",
                totp_secret="JBSWY3DPEHPK3PXP",
                tags=["finance"],
            ),
        }

    def initialize(self):
        return True

    def is_initialized(self):
        return True

    def is_unlocked(self):
        return self._unlocked

    def authenticate(self, password):
        if password == "MasterPass!123":
            self._unlocked = True
            return True, "ok"
        return False, "Invalid master password"

    def lock_vault(self):
        self._unlocked = False

    def get_secret_records(self, filter_text=""):
        return list(self._secrets.values())

    def get_secret(self, name):
        return self._secrets.get(name)


class TestBundledMcpServer(unittest.TestCase):
    def _setup_v2_client(self, tmp_path: Path):
        reg = DeviceRegistry(storage_path=tmp_path / "devices.json")
        keys = ServerKeyManager(key_path=tmp_path / "server_key.json")
        svc = _DummyMcpVaultService()
        sess = ServerSessionManager(service=svc)
        app = create_app(service=svc, registry=reg, session_manager=sess, key_manager=keys)
        tc = TestClient(app)

        server_pub = keys.get_public_key()
        c_priv, c_pub = generate_x25519_keypair()
        token = reg.issue_enrollment_token()
        enr = tc.post(
            f"/api/v1/devices/enroll?secret={token}",
            json={"device_name": "AI-Agent-Test", "client_public_key": c_pub},
        )
        self.assertEqual(enr.status_code, 202)
        dev_id = enr.json()["device_id"]
        self.assertTrue(reg.approve_device(enr.json()["fingerprint"]))

        def call_v2_post(path: str, payload: dict, session_token: str = None):
            ts = str(int(time.time()))
            nonce = generate_nonce()
            c2s = build_aad(V2_DIRECTION_C2S, "POST", path, dev_id, ts, nonce)
            s2c = build_aad(V2_DIRECTION_S2C, "POST", path, dev_id, ts, nonce)
            wire = dict(payload)
            if session_token:
                wire["_scm_session_token"] = session_token
            enc = encrypt_envelope(wire, c_priv, server_pub, c2s, V2_DIRECTION_C2S)
            resp = tc.post(
                path,
                json=enc,
                headers={
                    "X-Device-Id": dev_id,
                    "X-Transport-Version": "2",
                    "X-Timestamp": ts,
                    "X-Nonce": nonce,
                },
            )
            if resp.status_code == 200 and isinstance(resp.json(), dict) and resp.json().get("v") == 2:
                return resp, decrypt_envelope(resp.json(), c_priv, server_pub, s2c, V2_DIRECTION_S2C)
            return resp, resp.json()

        return tc, reg, dev_id, call_v2_post

    def test_mcp_requires_device_approval_and_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            tc, reg, dev_id, call_v2_post = self._setup_v2_client(Path(tmp))

            # Unauthenticated /mcp call must hit gatekeeper 404
            r_unauth = tc.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(r_unauth.status_code, 404)

            # Unlock via v2 handshake
            r_unlock, unlock_data = call_v2_post("/api/v1/auth/unlock", {"password": "MasterPass!123"})
            self.assertEqual(r_unlock.status_code, 200)
            session_token = unlock_data["token"]

            # Approved device with no session token -> 401
            r_nosess, _ = call_v2_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(r_nosess.status_code, 401)

            # Revoke device -> immediately blocked with 404
            self.assertTrue(reg.revoke_device(dev_id))
            r_rev, _ = call_v2_post(
                "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, session_token=session_token
            )
            self.assertEqual(r_rev.status_code, 404)

    def test_mcp_enforces_mcp_allowed_tag_and_e2e_encryption(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, _, call_v2_post = self._setup_v2_client(Path(tmp))
            _, unlock_data = call_v2_post("/api/v1/auth/unlock", {"password": "MasterPass!123"})
            sess = unlock_data["token"]

            # 1. initialize
            r_init, init_data = call_v2_post(
                "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, session_token=sess
            )
            self.assertEqual(r_init.status_code, 200)
            self.assertEqual(init_data["result"]["serverInfo"]["name"], "simple-credential-manager")

            # 2. tools/list exposes ONLY read-only tools
            _, tools_data = call_v2_post(
                "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session_token=sess
            )
            tool_names = [t["name"] for t in tools_data["result"]["tools"]]
            self.assertEqual(tool_names, ["list_secrets", "get_secret", "get_totp"])

            # 3. list_secrets returns ONLY 'mcp-allowed' metadata (no bank-login, no passwords!)
            r_list, list_data = call_v2_post(
                "/mcp",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_secrets", "arguments": {}}},
                session_token=sess,
            )
            self.assertEqual(r_list.status_code, 200)
            self.assertNotIn("allowed-secret-value-123", r_list.text)
            listed = json.loads(list_data["result"]["content"][0]["text"])
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["name"], "ci-token")
            self.assertNotIn("password", listed[0])
            self.assertTrue(listed[0]["has_totp"])

            # 4. get_secret succeeds for 'mcp-allowed' secret (and wire payload is encrypted!)
            r_get, get_data = call_v2_post(
                "/mcp",
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_secret", "arguments": {"name": "ci-token"}}},
                session_token=sess,
            )
            self.assertEqual(r_get.status_code, 200)
            self.assertNotIn("allowed-secret-value-123", r_get.text)
            self.assertFalse(get_data["result"]["isError"])
            secret_obj = json.loads(get_data["result"]["content"][0]["text"])
            self.assertEqual(secret_obj["password"], "allowed-secret-value-123")

            # 5. get_secret DENIED for non-'mcp-allowed' secret
            _, denied_data = call_v2_post(
                "/mcp",
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_secret", "arguments": {"name": "bank-login"}}},
                session_token=sess,
            )
            self.assertTrue(denied_data["result"]["isError"])
            self.assertIn("mcp-allowed", denied_data["result"]["content"][0]["text"])

            # 6. get_totp works for 'mcp-allowed' (no raw seed!) and DENIED for 'bank-login'
            _, totp_data = call_v2_post(
                "/mcp",
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_totp", "arguments": {"name": "ci-token"}}},
                session_token=sess,
            )
            self.assertFalse(totp_data["result"]["isError"])
            totp_obj = json.loads(totp_data["result"]["content"][0]["text"])
            self.assertEqual(len(totp_obj["code"]), 6)
            self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(totp_obj))

            _, totp_denied = call_v2_post(
                "/mcp",
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_totp", "arguments": {"name": "bank-login"}}},
                session_token=sess,
            )
            self.assertTrue(totp_denied["result"]["isError"])


class TestMcpCliCommands(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()

    @patch("dev.abhishekraha.secretmanager.providers.RemoteHttpClient.RemoteHttpClient")
    def test_mcp_enroll_prints_fingerprint_and_approve_hint(self, mock_client_cls):
        from dev.abhishekraha.secretmanager.cli.ModernCli import app

        mock_client = MagicMock()
        mock_client.enroll_device.return_value = {
            "device_id": "dev-mcp001",
            "fingerprint": "deadbeef1234",
            "server_fingerprint": "cafebabe5678",
        }
        mock_client_cls.return_value = mock_client

        result = self.runner.invoke(
            app,
            ["mcp", "enroll", "--server", "http://192.0.2.10:8080", "--secret", "tok-123", "--name", "Test-Agent"],
        )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        mock_client.enroll_device.assert_called_once_with("tok-123", "Test-Agent")
        self.assertIn("dev-mcp001", result.output)
        self.assertIn("deadbeef1234", result.output)
        self.assertIn("scm server devices approve deadbeef1234", result.output)

    @patch("dev.abhishekraha.secretmanager.providers.RemoteHttpClient.RemoteHttpClient")
    def test_mcp_bridge_relays_jsonrpc_and_locks_on_exit(self, mock_client_cls):
        from dev.abhishekraha.secretmanager.cli.ModernCli import mcp_bridge

        mock_client = MagicMock()
        mock_client.is_enrolled.return_value = True

        def fake_post(path, payload, session_token=None):
            if path == "/api/v1/auth/unlock":
                return {"token": "sess-xyz"}
            if path == "/mcp":
                return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"ok": True}}
            return {}

        mock_client.post_encrypted.side_effect = fake_post
        mock_client_cls.return_value = mock_client

        fake_stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 42, "method": "ping"}) + "\n"
            + "not-json\n"
        )
        fake_stdout = io.StringIO()

        with patch.dict(os.environ, {"SCM_MASTER_PASSWORD": "MasterPass!123"}), \
             patch("sys.stdin", fake_stdin), \
             patch("sys.stdout", fake_stdout):
            mcp_bridge(server="http://192.0.2.10:8080", config=None)

        mock_client.verify_pinned_server_key.assert_called_once()
        lines = [json.loads(line) for line in fake_stdout.getvalue().strip().splitlines()]
        # Notification produces no stdout line; ping + parse error produce 2 responses.
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["id"], 42)
        self.assertEqual(lines[0]["result"], {"ok": True})
        self.assertEqual(lines[1]["error"]["code"], -32700)
        # Ensure lock was called in finally block.
        mock_client.post_encrypted.assert_any_call("/api/v1/auth/lock", {}, session_token="sess-xyz")


if __name__ == "__main__":
    unittest.main()
