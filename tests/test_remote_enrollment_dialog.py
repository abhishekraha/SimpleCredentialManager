import sys
import unittest
from unittest.mock import MagicMock

try:
    from PySide6 import QtWidgets
    from PySide6.QtWidgets import QApplication
    HAS_QT = True
except ImportError:
    HAS_QT = False

from dev.abhishekraha.secretmanager.providers.RemoteVaultProvider import RemoteVaultProvider


@unittest.skipUnless(HAS_QT, "PySide6 not installed")
class TestRemoteEnrollmentDialog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv)

    def _make_provider(self, enrolled=False):
        client = MagicMock()
        client.server_url = "http://localhost:8080"
        client.get.return_value = {"status": "ok"}
        client.is_enrolled.return_value = enrolled
        client.fingerprint = ""
        client.device_id = ""
        return RemoteVaultProvider(client=client), client

    def _make_dialog(self, provider):
        from dev.abhishekraha.secretmanager.ui.ModernAuthDialog import ModernAuthDialog
        dialog = ModernAuthDialog(service=provider)
        self.addCleanup(dialog._stop_timer)
        self.addCleanup(dialog.close)
        return dialog

    def test_unenrolled_device_prompts_for_secret_and_shows_fingerprint(self):
        provider, client = self._make_provider(enrolled=False)
        dialog = self._make_dialog(provider)
        self.assertEqual(dialog._remote_mode, "enroll")
        self.assertEqual(dialog.windowTitle().split("—")[-1].strip(), "Device Enrollment")

        client.enroll_device.return_value = {
            "device_id": "dev-12345678",
            "device_token": "device-token-secret",
            "fingerprint": "abc123fingerprint",
            "status": "PENDING",
        }
        dialog.enroll_token_input.setText("http://localhost:8080/enroll?secret=enroll-secret-xyz")
        dialog.device_name_input.setText("My Desktop")
        dialog._handle_remote_enroll()

        client.enroll_device.assert_called_once_with("enroll-secret-xyz", "My Desktop")
        self.assertEqual(dialog._remote_mode, "pending")
        self.assertIn("abc123fingerprint", dialog.fingerprint_value.text())
        self.assertIn(
            "scm server devices approve abc123fingerprint",
            dialog.approve_command_label.text(),
        )

        client.check_device_status.return_value = {"approved": False, "status": "PENDING"}
        dialog._resolve_remote_state()
        self.assertEqual(dialog._remote_mode, "pending")

        client.check_device_status.return_value = {"approved": True}
        dialog._resolve_remote_state()
        self.assertEqual(dialog._remote_mode, "login")
        self.assertEqual(dialog.windowTitle().split("—")[-1].strip(), "Unlock Vault")
        self.assertFalse(hasattr(dialog, "wipe_btn"))
        self.assertTrue(dialog.submit_btn.isEnabled())

    def test_already_enrolled_pending_device_shows_saved_fingerprint(self):
        provider, client = self._make_provider(enrolled=True)
        client.check_device_status.return_value = {
            "approved": False,
            "status": "PENDING",
            "device_id": "dev-pending",
            "fingerprint": "saved-pending-fingerprint",
        }
        dialog = self._make_dialog(provider)
        self.assertEqual(dialog._remote_mode, "pending")
        self.assertIn("saved-pending-fingerprint", dialog.fingerprint_value.text())
        self.assertIn("Device ID: dev-pending", dialog.device_id_value.text())

    def test_approved_device_goes_straight_to_unlock_page(self):
        provider, client = self._make_provider(enrolled=True)
        client.check_device_status.return_value = {"approved": True}
        dialog = self._make_dialog(provider)
        self.assertEqual(dialog._remote_mode, "login")
        self.assertEqual(dialog.pwd_input.placeholderText(), "Enter Master Password")

    def test_revoked_device_returns_to_enrollment_with_explanation(self):
        provider, client = self._make_provider(enrolled=True)
        client.check_device_status.return_value = {"approved": False, "status": "UNKNOWN"}
        dialog = self._make_dialog(provider)
        self.assertEqual(dialog._remote_mode, "enroll")
        self.assertIn("not approved", dialog.enroll_error_label.text())

    def test_enrollment_failure_shows_error_and_stays_on_enroll_page(self):
        provider, client = self._make_provider(enrolled=False)
        client.enroll_device.side_effect = PermissionError("Enrollment rejected: Invalid secret")
        dialog = self._make_dialog(provider)
        dialog.enroll_token_input.setText("wrong-secret")
        dialog._handle_remote_enroll()
        self.assertEqual(dialog._remote_mode, "enroll")
        self.assertIn("Invalid secret", dialog.enroll_error_label.text())
        self.assertTrue(dialog.enroll_btn.isEnabled())


if __name__ == "__main__":
    unittest.main()
