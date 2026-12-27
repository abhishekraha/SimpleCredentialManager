"""
PySide6 Master Password Authentication & Setup Dialog for Modern UI.
Handles initial vault setup, unlocking, lockout tracking, remote device
enrollment/approval, and vault wipe options.
"""

import socket
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Ensure project root is in sys.path
_project_root = str(Path(__file__).resolve().parents[4])
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

try:
    from PySide6 import QtCore, QtGui, QtWidgets
    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtWidgets import (
        QApplication,
        QDialog,
        QVBoxLayout,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QMessageBox,
        QFrame,
        QStackedWidget,
        QWidget,
    )
    HAS_QT = True
except ImportError:
    HAS_QT = False
    QDialog = object

from dev.abhishekraha.secretmanager.config.SecretManagerConfig import APP_NAME, APP_VERSION
from dev.abhishekraha.secretmanager.core.SecretManagerService import SecretManagerService
from dev.abhishekraha.secretmanager.ui.Themes import DARK_THEME_QSS


class ModernAuthDialog(QDialog):
    """
    Dialog displayed when opening Modern UI to ensure the vault is authenticated
    before the main application window is accessible.
    """

    def __init__(self, service: SecretManagerService, parent=None):
        if not HAS_QT:
            raise ImportError("PySide6 is required to instantiate ModernAuthDialog.")

        super().__init__(parent)
        self.service = service
        self.authenticated = False
        self.is_remote = self._is_remote_provider(service)
        self._remote_mode = None
        self._poll_ticks = 0
        self._pending_fingerprint = ""
        self._pending_device_id = ""

        self.setStyleSheet(DARK_THEME_QSS)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)

        if self.is_remote:
            self.is_first_time = False
            self._init_remote_flow()
        else:
            try:
                self.service.initialize()
            except Exception:
                pass
            self.is_first_time = not self.service.is_initialized()
            self.setWindowTitle(
                f"{APP_NAME} — {'Initial Setup' if self.is_first_time else 'Unlock Vault'}"
            )
            self.setFixedSize(460, 360 if self.is_first_time else 320)
            self._build_stack()
            self.login_page = self._build_login_page()
            self.stack.addWidget(self.login_page)
            self._show_page(self.login_page)
            self._refresh_lockout()

        # Timer to tick lockout countdown and poll pending remote approvals
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._on_timer_tick)
        self.timer.start(1000)
        self.finished.connect(self._stop_timer)

    @staticmethod
    def _is_remote_provider(service) -> bool:
        try:
            from dev.abhishekraha.secretmanager.providers.RemoteVaultProvider import (
                RemoteVaultProvider,
            )
            if isinstance(service, RemoteVaultProvider):
                return True
        except Exception:
            pass
        return all(
            hasattr(service, attr)
            for attr in ("client", "enroll_device", "get_device_status")
        )

    def _build_stack(self):
        self.stack = QStackedWidget(self)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.stack)

    def _show_page(self, page: QWidget):
        self.stack.setCurrentWidget(page)

    @staticmethod
    def _line_edit_style() -> str:
        return """
            QLineEdit {
                background-color: #1E222A;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 9px 12px;
                color: #F8FAFC;
                font-size: 13px;
            }
            QLineEdit:focus {
                border: 1px solid #10B981;
            }
        """

    def _primary_button(self, text: str, parent: QWidget) -> QPushButton:
        button = QPushButton(text, parent)
        button.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #10B981, stop:1 #06B6D4);
                border: none;
                border-radius: 6px;
                padding: 10px 20px;
                color: #000000;
                font-weight: bold;
                font-size: 13px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #34D399, stop:1 #22D3EE);
            }
            QPushButton:disabled {
                background-color: #334155;
                color: #64748B;
            }
        """)
        return button

    def _secondary_button(self, text: str, parent: QWidget) -> QPushButton:
        button = QPushButton(text, parent)
        button.setStyleSheet("""
            QPushButton {
                background-color: #1E293B;
                border: 1px solid #334155;
                color: #CBD5E1;
                padding: 9px 14px;
                border-radius: 6px;
                font-size: 12px;
            }
            QPushButton:hover {
                background-color: #334155;
                color: #F8FAFC;
            }
        """)
        return button

    # ------------------------------------------------------------------
    # Standard / Local Login Page
    # ------------------------------------------------------------------
    def _build_login_page(self) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 28, 32, 28)
        layout.setSpacing(14)

        title_label = QLabel(f"🔐 {APP_NAME}", page)
        title_label.setStyleSheet("font-size: 18px; font-weight: bold; color: #10B981;")
        layout.addWidget(title_label)

        if self.is_first_time:
            sub_text = "Create your master password to initialize your encrypted local vault."
        elif self.is_remote:
            sub_text = "Enter your master password to unlock the remote encrypted vault."
        else:
            sub_text = "Enter your master password to unlock your sovereign vault."
        subtitle = QLabel(sub_text, page)
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet("color: #94A3B8; font-size: 12px; margin-bottom: 6px;")
        layout.addWidget(subtitle)

        self.pwd_input = QLineEdit(page)
        self.pwd_input.setEchoMode(QLineEdit.Password)
        self.pwd_input.setPlaceholderText("Enter Master Password")
        self.pwd_input.setStyleSheet(self._line_edit_style())
        layout.addWidget(self.pwd_input)

        if self.is_first_time:
            self.confirm_pwd_input = QLineEdit(page)
            self.confirm_pwd_input.setEchoMode(QLineEdit.Password)
            self.confirm_pwd_input.setPlaceholderText("Confirm Master Password")
            self.confirm_pwd_input.setStyleSheet(self._line_edit_style())
            layout.addWidget(self.confirm_pwd_input)
            self.confirm_pwd_input.returnPressed.connect(self._handle_submit)

        self.pwd_input.returnPressed.connect(
            self._handle_submit if not self.is_first_time else self.confirm_pwd_input.setFocus
        )

        self.error_label = QLabel("", page)
        self.error_label.setStyleSheet("color: #EF4444; font-size: 11px;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)

        if not self.is_first_time and not self.is_remote:
            self.wipe_btn = QPushButton("Reset / Wipe", page)
            self.wipe_btn.setStyleSheet("""
                QPushButton {
                    background-color: #331A1E;
                    border: 1px solid #7F1D1D;
                    color: #FCA5A5;
                    padding: 9px 14px;
                    border-radius: 6px;
                    font-size: 12px;
                }
                QPushButton:hover {
                    background-color: #7F1D1D;
                    color: #FFFFFF;
                }
            """)
            self.wipe_btn.clicked.connect(self._confirm_and_wipe)
            self.wipe_btn.setVisible(False)  # Revealed after failed attempts
            btn_layout.addWidget(self.wipe_btn)

        self.submit_btn = self._primary_button(
            "Create Vault" if self.is_first_time else "Unlock",
            page,
        )
        self.submit_btn.clicked.connect(self._handle_submit)
        btn_layout.addWidget(self.submit_btn)

        layout.addLayout(btn_layout)
        return page

    # ------------------------------------------------------------------
    # Remote Device Enrollment + Approval Pages
    # ------------------------------------------------------------------
    def _init_remote_flow(self):
        self._build_stack()
        self.login_page = self._build_login_page()
        self.enroll_page = self._build_enroll_page()
        self.pending_page = self._build_pending_page()
        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.enroll_page)
        self.stack.addWidget(self.pending_page)

        try:
            reachable = bool(self.service.is_initialized())
        except Exception:
            reachable = False

        if not reachable:
            server_url = self._server_url()
            self._show_enroll_page(
                error=(
                    f"Unable to reach the remote server at {server_url}. "
                    "Check the server address and that SCM Server Mode is running."
                )
            )
            return

        if not self._safe_is_enrolled():
            self._show_enroll_page()
            return

        self._resolve_remote_state()

    def _server_url(self) -> str:
        client = getattr(self.service, "client", None)
        return str(getattr(client, "server_url", "remote server"))

    def _safe_is_enrolled(self) -> bool:
        try:
            return bool(self.service.is_enrolled())
        except Exception:
            return False

    def _safe_device_fingerprint(self) -> str:
        try:
            return str(self.service.get_device_fingerprint() or "")
        except Exception:
            return ""

    def _safe_device_id(self) -> str:
        try:
            return str(self.service.get_device_id() or "")
        except Exception:
            return ""

    def _build_enroll_page(self) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)

        title_label = QLabel("📡 Enroll This Device", page)
        title_label.setStyleSheet("font-size: 18px; font-weight: bold; color: #38BDF8;")
        layout.addWidget(title_label)

        subtitle = QLabel(
            "This remote server requires device approval before signing in. "
            "Register this device with the one-time enrollment secret from the server host.",
            page,
        )
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet("color: #94A3B8; font-size: 12px;")
        layout.addWidget(subtitle)

        helper = QLabel(
            "Get the secret from the server startup output or run on the server host:\n"
            "scm server devices token --show",
            page,
        )
        helper.setWordWrap(True)
        helper.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        helper.setStyleSheet(
            "color: #CBD5E1; font-size: 11px; background-color: #111827; "
            "border: 1px solid #334155; border-radius: 6px; padding: 8px;"
        )
        layout.addWidget(helper)

        token_label = QLabel("Enrollment secret (or /enroll?secret=... URL)", page)
        token_label.setStyleSheet("color: #CBD5E1; font-size: 12px;")
        layout.addWidget(token_label)

        self.enroll_token_input = QLineEdit(page)
        self.enroll_token_input.setPlaceholderText("Paste enrollment secret")
        self.enroll_token_input.setStyleSheet(self._line_edit_style())
        self.enroll_token_input.returnPressed.connect(self._handle_remote_enroll)
        layout.addWidget(self.enroll_token_input)

        name_label = QLabel("Device name (shown to the server administrator)", page)
        name_label.setStyleSheet("color: #CBD5E1; font-size: 12px;")
        layout.addWidget(name_label)

        default_name = socket.gethostname() or "Desktop Client"
        self.device_name_input = QLineEdit(page)
        self.device_name_input.setText(default_name)
        self.device_name_input.setPlaceholderText("Desktop Client")
        self.device_name_input.setStyleSheet(self._line_edit_style())
        self.device_name_input.returnPressed.connect(self._handle_remote_enroll)
        layout.addWidget(self.device_name_input)

        self.enroll_error_label = QLabel("", page)
        self.enroll_error_label.setStyleSheet("color: #EF4444; font-size: 11px;")
        self.enroll_error_label.setWordWrap(True)
        layout.addWidget(self.enroll_error_label)

        self.enroll_btn = self._primary_button("Register Device", page)
        self.enroll_btn.clicked.connect(self._handle_remote_enroll)
        layout.addWidget(self.enroll_btn)
        return page

    def _build_pending_page(self) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)

        title_label = QLabel("⏳ Awaiting Server Approval", page)
        title_label.setStyleSheet("font-size: 18px; font-weight: bold; color: #F59E0B;")
        layout.addWidget(title_label)

        subtitle = QLabel(
            "Your device is registered. An administrator must approve it locally on "
            "the server host before you can unlock the vault.",
            page,
        )
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet("color: #94A3B8; font-size: 12px;")
        layout.addWidget(subtitle)

        fp_caption = QLabel("Device Fingerprint", page)
        fp_caption.setStyleSheet("color: #CBD5E1; font-size: 12px; font-weight: bold;")
        layout.addWidget(fp_caption)

        self.fingerprint_value = QLabel("—", page)
        self.fingerprint_value.setWordWrap(True)
        self.fingerprint_value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.fingerprint_value.setStyleSheet(
            "color: #F8FAFC; font-size: 11px; background-color: #111827; "
            "border: 1px solid #334155; border-radius: 6px; padding: 8px;"
        )
        layout.addWidget(self.fingerprint_value)

        self.device_id_value = QLabel("Device ID: —", page)
        self.device_id_value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.device_id_value.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(self.device_id_value)

        self.server_fp_value = QLabel("Server Fingerprint (pinned): —", page)
        self.server_fp_value.setWordWrap(True)
        self.server_fp_value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.server_fp_value.setStyleSheet("color: #38BDF8; font-size: 10px;")
        layout.addWidget(self.server_fp_value)

        command_caption = QLabel("Run this on the server host (or in the container):", page)
        command_caption.setStyleSheet("color: #CBD5E1; font-size: 12px;")
        layout.addWidget(command_caption)

        self.approve_command_label = QLabel("scm server devices approve <fingerprint>", page)
        self.approve_command_label.setWordWrap(True)
        self.approve_command_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.approve_command_label.setStyleSheet(
            "color: #10B981; font-size: 11px; background-color: #111827; "
            "border: 1px solid #334155; border-radius: 6px; padding: 8px;"
        )
        layout.addWidget(self.approve_command_label)

        self.pending_status_label = QLabel("Waiting for approval...", page)
        self.pending_status_label.setWordWrap(True)
        self.pending_status_label.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(self.pending_status_label)

        button_row = QHBoxLayout()
        button_row.setSpacing(10)
        self.copy_fp_btn = self._secondary_button("Copy Fingerprint", page)
        self.copy_fp_btn.clicked.connect(self._copy_fingerprint)
        button_row.addWidget(self.copy_fp_btn)

        self.check_approval_btn = self._primary_button("Check Approval", page)
        self.check_approval_btn.clicked.connect(self._manual_check_approval)
        button_row.addWidget(self.check_approval_btn)
        layout.addLayout(button_row)

        self.re_register_btn = self._secondary_button("Re-register Device", page)
        self.re_register_btn.clicked.connect(lambda: self._show_enroll_page())
        layout.addWidget(self.re_register_btn)
        return page

    def _show_login_page(self):
        self._remote_mode = "login"
        self._poll_ticks = 0
        self.setWindowTitle(f"{APP_NAME} — Unlock Vault")
        self.setFixedSize(460, 330)
        self._show_page(self.login_page)
        self._refresh_lockout()

    def _show_enroll_page(self, error: str = ""):
        self._remote_mode = "enroll"
        self._poll_ticks = 0
        self.setWindowTitle(f"{APP_NAME} — Device Enrollment")
        self.setFixedSize(460, 480)
        self.enroll_token_input.clear()
        self.enroll_error_label.setText(error or "")
        self._show_page(self.enroll_page)

    def _show_pending_page(self, fingerprint: str, device_id: str):
        self._remote_mode = "pending"
        self._poll_ticks = 0
        self._pending_fingerprint = fingerprint or ""
        self._pending_device_id = device_id or ""
        self.fingerprint_value.setText(self._pending_fingerprint or "(not available yet)")
        self.device_id_value.setText(f"Device ID: {self._pending_device_id or '—'}")
        server_fp = ""
        if hasattr(self.service, "get_server_fingerprint"):
            try:
                server_fp = str(self.service.get_server_fingerprint() or "")
            except Exception:
                server_fp = ""
        if server_fp:
            self.server_fp_value.setText(
                f"Server Fingerprint (verify against 'scm server key --show'): {server_fp}"
            )
            self.server_fp_value.setVisible(True)
        else:
            self.server_fp_value.setVisible(False)
        approve_target = self._pending_fingerprint or self._pending_device_id or "<fingerprint>"
        self.approve_command_label.setText(f"scm server devices approve {approve_target}")
        self.pending_status_label.setText("Waiting for approval...")
        self.setWindowTitle(f"{APP_NAME} — Device Approval Pending")
        self.setFixedSize(460, 515 if server_fp else 470)
        self._show_page(self.pending_page)

    @staticmethod
    def _extract_enrollment_secret(raw_input: str) -> str:
        raw = (raw_input or "").strip()
        if not raw:
            return ""
        if "secret=" in raw:
            try:
                candidate = raw if "://" in raw or raw.startswith("/") else f"http://placeholder/{raw.lstrip('/')}"
                values = parse_qs(urlparse(candidate).query).get("secret")
                if values and values[0].strip():
                    return values[0].strip()
            except Exception:
                pass
            return raw.split("secret=", 1)[1].split("&", 1)[0].strip()
        return raw

    def _handle_remote_enroll(self):
        secret = self._extract_enrollment_secret(self.enroll_token_input.text())
        if not secret:
            self.enroll_error_label.setText("Please enter the enrollment secret from the server host.")
            return
        device_name = self.device_name_input.text().strip() or socket.gethostname() or "Desktop Client"

        self.enroll_error_label.setText("")
        self.enroll_btn.setEnabled(False)
        self.enroll_btn.setText("Registering...")
        try:
            result = self.service.enroll_device(secret, device_name)
        except Exception as exc:
            self.enroll_error_label.setText(str(exc) or "Device enrollment failed.")
            self.enroll_btn.setEnabled(True)
            self.enroll_btn.setText("Register Device")
            return
        self.enroll_btn.setEnabled(True)
        self.enroll_btn.setText("Register Device")
        self.enroll_token_input.clear()

        if not isinstance(result, dict):
            result = {}
        fingerprint = result.get("fingerprint") or self._safe_device_fingerprint()
        device_id = result.get("device_id") or self._safe_device_id()
        self._show_pending_page(fingerprint, device_id)

    def _resolve_remote_state(self):
        try:
            status = self.service.get_device_status()
        except Exception as exc:
            if self._remote_mode == "pending":
                self.pending_status_label.setText(f"Unable to check approval status: {exc}")
            else:
                self._show_enroll_page(error=f"Unable to check device status: {exc}")
            return

        if not isinstance(status, dict):
            status = {}

        if status.get("approved") is True:
            if self._remote_mode != "login":
                self._show_login_page()
            return

        state = str(status.get("status", "")).upper()
        if state == "PENDING":
            fingerprint = (
                status.get("fingerprint")
                or self._pending_fingerprint
                or self._safe_device_fingerprint()
            )
            device_id = (
                status.get("device_id")
                or self._pending_device_id
                or self._safe_device_id()
            )
            self._show_pending_page(fingerprint, device_id)
            return

        if self._remote_mode == "pending" and not state:
            # Older server returned only {"approved": false}; keep waiting.
            self.pending_status_label.setText("Waiting for approval...")
            return

        self._show_enroll_page(
            error=(
                "This device is not approved by the server (it may have been revoked). "
                "Register it again or ask the administrator to approve the pending device."
            )
        )

    def _manual_check_approval(self):
        self.pending_status_label.setText("Checking approval status...")
        self._resolve_remote_state()
        if self._remote_mode == "pending" and self.pending_status_label.text() == "Checking approval status...":
            self.pending_status_label.setText("Not approved yet. Waiting for approval...")

    def _copy_fingerprint(self):
        fingerprint = self._pending_fingerprint or self._safe_device_fingerprint()
        if fingerprint and HAS_QT:
            QApplication.clipboard().setText(fingerprint)
            self.pending_status_label.setText("Fingerprint copied to clipboard.")

    # ------------------------------------------------------------------
    # Timers / Lockout / Authentication
    # ------------------------------------------------------------------
    def _stop_timer(self, *args):
        if hasattr(self, "timer") and self.timer:
            self.timer.stop()

    def _on_timer_tick(self):
        if self.is_remote:
            if self._remote_mode == "pending":
                self._poll_ticks += 1
                if self._poll_ticks >= 2:
                    self._poll_ticks = 0
                    self._resolve_remote_state()
            elif self._remote_mode == "login":
                self._refresh_lockout()
            return
        self._refresh_lockout()

    def _refresh_lockout(self):
        if self.is_first_time:
            return
        if self.is_remote and self._remote_mode != "login":
            return
        if not hasattr(self, "submit_btn") or not hasattr(self, "pwd_input"):
            return

        try:
            status = self.service.get_lockout_status()
        except Exception:
            return
        if not isinstance(status, dict):
            return
        if status.get("is_locked_out"):
            rem = status.get("remaining_seconds", 0)
            self.submit_btn.setEnabled(False)
            self.pwd_input.setEnabled(False)
            self.error_label.setText(f"Too many failed attempts. Vault locked. Try again in {rem}s.")
            if hasattr(self, "wipe_btn"):
                self.wipe_btn.setVisible(True)
        else:
            self.submit_btn.setEnabled(True)
            self.pwd_input.setEnabled(True)
            if hasattr(self, "wipe_btn"):
                failed_count = status.get("failed_attempts", 0)
                if failed_count >= 3:
                    self.wipe_btn.setVisible(True)

    def _handle_submit(self):
        pwd = self.pwd_input.text()
        if not pwd:
            self.error_label.setText("Master password cannot be empty.")
            return

        if self.is_first_time:
            confirm = self.confirm_pwd_input.text()
            if pwd != confirm:
                self.error_label.setText("Passwords do not match.")
                return
            try:
                self.service.setup_master_password(pwd, confirm)
                ok, msg = self.service.authenticate(pwd)
                if ok:
                    self.authenticated = True
                    self.accept()
                else:
                    self.error_label.setText(msg or "Failed to authenticate new vault.")
            except Exception as exc:
                self.error_label.setText(str(exc))
        else:
            try:
                ok, msg = self.service.authenticate(pwd)
            except Exception as exc:
                ok, msg = False, str(exc)
            if ok:
                self.authenticated = True
                self.accept()
            else:
                self.pwd_input.clear()
                self.error_label.setText(msg or "Invalid master password.")
                lowered = (msg or "").lower()
                if self.is_remote and any(
                    marker in lowered
                    for marker in (
                        "device not approved",
                        "not approved by the server",
                        "service unavailable",
                        "not enrolled",
                    )
                ):
                    self._resolve_remote_state()
                    return
                self._refresh_lockout()

    def _confirm_and_wipe(self):
        confirm = QMessageBox.warning(
            self,
            "Reset Vault Confirmation",
            "Are you sure you want to permanently wipe all stored credentials?\n\n"
            "This action cannot be undone. Type confirmation in the next step.",
            QMessageBox.Yes | QMessageBox.No,
        )
        if confirm == QMessageBox.Yes:
            text, ok = QtWidgets.QInputDialog.getText(
                self,
                "Type Confirmation",
                "To confirm complete vault wipe, type 'WIPE' below:",
            )
            if ok and text == "WIPE":
                self.service.reset_vault_and_wipe_all()
                QMessageBox.information(
                    self,
                    "Vault Reset",
                    "The vault has been completely wiped. Application will now restart for initial setup.",
                )
                self.reject()
