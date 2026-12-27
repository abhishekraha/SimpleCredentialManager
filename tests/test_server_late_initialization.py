import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from starlette.testclient import TestClient

from dev.abhishekraha.secretmanager.codec import CodecUtils
from dev.abhishekraha.secretmanager.core.SecretManagerService import SecretManagerService
from dev.abhishekraha.secretmanager.server.ServerApp import create_app


class ServerLateInitializationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.app_home = root / "home"
        self.app_config = root / "config"
        self.app_home.mkdir(parents=True, exist_ok=True)
        self.app_config.mkdir(parents=True, exist_ok=True)
        self.metadata_path = self.app_config / ".simpleCredentialManager.metadata"
        self.secret_path = self.app_home / ".simpleCredentialManager.secret"
        self.db_path = self.app_home / "vault.scmdb"

        self.patches = [
            patch("dev.abhishekraha.secretmanager.config.SecretManagerConfig.APP_HOME_DIR", self.app_home),
            patch("dev.abhishekraha.secretmanager.config.SecretManagerConfig.APP_CONFIG_DIR", self.app_config),
            patch("dev.abhishekraha.secretmanager.config.SecretManagerConfig.SECRET_MANAGER_META_DATA", self.metadata_path),
            patch("dev.abhishekraha.secretmanager.config.SecretManagerConfig.SECRET_FILE", self.secret_path),
            patch("dev.abhishekraha.secretmanager.config.SecretManagerConfig.VAULT_DB_FILE", self.db_path),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.APP_HOME_DIR", self.app_home),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.APP_CONFIG_DIR", self.app_config),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.SECRET_MANAGER_META_DATA", self.metadata_path),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.SECRET_FILE", self.secret_path),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.VAULT_DB_FILE", self.db_path),
            patch("dev.abhishekraha.secretmanager.core.SecretManagerService.audit_action", lambda *args, **kwargs: None),
            patch("dev.abhishekraha.secretmanager.storage.StorageMigrator.SECRET_FILE", self.secret_path),
            patch("dev.abhishekraha.secretmanager.storage.StorageMigrator.SECRET_MANAGER_META_DATA", self.metadata_path),
            patch("dev.abhishekraha.secretmanager.storage.StorageMigrator.VAULT_DB_FILE", self.db_path),
        ]
        for patcher in self.patches:
            patcher.start()

        self.password = "CorrectMasterPassword123!"

    def tearDown(self):
        for patcher in self.patches:
            patcher.stop()
        CodecUtils.clear_derived_key()
        self.temp_dir.cleanup()

    def _make_server(self):
        service = SecretManagerService(client_name="scm-server")
        registry = MagicMock()
        registry.is_device_approved.side_effect = lambda token: token == "approved-device-token"
        session_manager = MagicMock()
        session_manager.create_session.return_value = "valid-session-token"
        session_manager.validate_session.return_value = True
        app = create_app(service=service, registry=registry, session_manager=session_manager)
        return service, TestClient(app)

    def test_server_authenticates_after_vault_is_initialized_externally(self):
        service, client = self._make_server()
        self.assertIsNone(service._metadata_manager)
        self.assertEqual(503, client.get("/enroll").status_code)

        # Simulate `scm` initializing the vault in another process after server startup.
        cli_service = SecretManagerService(client_name="cli")
        cli_service.setup_master_password(self.password, self.password)

        headers = {"X-Device-Token": "approved-device-token"}
        status_resp = client.get("/api/v1/auth/status", headers=headers)
        self.assertEqual(200, status_resp.status_code)
        self.assertFalse(status_resp.json()["unlocked"])

        unlock_resp = client.post(
            "/api/v1/auth/unlock",
            headers=headers,
            json={"password": self.password},
        )
        self.assertEqual(200, unlock_resp.status_code)
        self.assertTrue(unlock_resp.json()["unlocked"])
        self.assertTrue(self.db_path.exists())
        self.assertTrue(self.metadata_path.exists())

    def test_migrated_vault_stays_initialized_across_restarts(self):
        service = SecretManagerService(client_name="cli")
        service.setup_master_password(self.password, self.password)
        ok, _ = service.authenticate(self.password)
        self.assertTrue(ok)
        self.assertTrue(self.metadata_path.exists())
        self.assertFalse(self.metadata_path.with_suffix(".metadata.backup").exists())

        restarted = SecretManagerService(client_name="cli")
        self.assertTrue(restarted.is_initialized())
        self.assertTrue(restarted.initialize())
        ok, _ = restarted.authenticate(self.password)
        self.assertTrue(ok)

    def test_removes_stale_metadata_backup_when_active_metadata_exists(self):
        service = SecretManagerService(client_name="cli")
        service.setup_master_password(self.password, self.password)
        ok, _ = service.authenticate(self.password)
        self.assertTrue(ok)

        backup = self.metadata_path.with_suffix(".metadata.backup")
        backup.write_bytes(self.metadata_path.read_bytes())
        self.assertTrue(backup.exists())

        restarted = SecretManagerService(client_name="cli")
        self.assertTrue(restarted.is_initialized())
        self.assertFalse(backup.exists())

    def test_recovers_metadata_from_backup_for_existing_broken_migration_state(self):
        service = SecretManagerService(client_name="cli")
        service.setup_master_password(self.password, self.password)
        ok, _ = service.authenticate(self.password)
        self.assertTrue(ok)
        self.assertTrue(self.metadata_path.exists())

        # Reproduce the old post-migration state where .metadata was renamed away.
        backup = self.metadata_path.with_suffix(".metadata.backup")
        backup.write_bytes(self.metadata_path.read_bytes())
        self.metadata_path.unlink()

        restarted = SecretManagerService(client_name="cli")
        self.assertTrue(restarted.is_initialized())
        self.assertTrue(self.metadata_path.exists())
        self.assertFalse(backup.exists())
        self.assertTrue(restarted.initialize())
        ok, _ = restarted.authenticate(self.password)
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
