import csv
import io
import json
import string
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime
from pathlib import Path
from random import SystemRandom
from secrets import choice, token_bytes

from dev.abhishekraha.secretmanager.codec import CodecUtils, SerDeUtils
from dev.abhishekraha.secretmanager.config.SecretManagerConfig import (
    APP_CONFIG_DIR,
    APP_HOME_DIR,
    BUG_REPORT_URL,
    DEFAULT_ENCRYPTED_BACKUP,
    DEFAULT_EXPORT_CSV,
    ENCRYPTED_BACKUP_FILE_EXTENSION,
    SECRET_FILE,
    SECRET_MANAGER_META_DATA,
    VAULT_DB_FILE,
)
from dev.abhishekraha.secretmanager.model.Secret import Secret
from dev.abhishekraha.secretmanager.model.SecretManagerMetaDataManager import (
    SecretManagerMetaDataManager,
)
from dev.abhishekraha.secretmanager.storage.SqliteVaultStorage import SqliteVaultStorage
from dev.abhishekraha.secretmanager.storage.StorageMigrator import StorageMigrator
from dev.abhishekraha.secretmanager.utils.AuditLogger import audit_action


PASSWORD_GENERATION_LENGTH = 20
PASSWORD_GENERATION_SYMBOLS = "!@#$%^&*()-_=+[]{}"
ENCRYPTED_BACKUP_FORMAT = "simple-credential-manager-encrypted-backup"
ENCRYPTED_BACKUP_VERSION = 1
EXPECTED_IMPORT_HEADERS = ["name", "username", "password", "url", "comments", "created_at", "updated_at"]


class SecretManagerService:
    def __init__(self, client_name="unknown"):
        self._client_name = client_name
        self._metadata_manager = None
        self._secrets = {}

    def initialize(self):
        self._ensure_app_dirs()
        self._clear_session()
        self._restore_metadata_from_backup_if_needed()
        if not SECRET_MANAGER_META_DATA.exists():
            self._metadata_manager = None
            self._audit("service_initialized", configured=False)
            return False
        try:
            self._metadata_manager = SerDeUtils.load(SECRET_MANAGER_META_DATA)
        except Exception as exc:
            self._audit(
                "service_initialization_failed",
                status="failed",
                reason=type(exc).__name__,
            )
            raise
        self._audit("service_initialized", configured=True)
        return True

    def is_initialized(self):
        self._restore_metadata_from_backup_if_needed()
        return SECRET_MANAGER_META_DATA.exists()

    def is_unlocked(self):
        try:
            CodecUtils.get_derived_key()
            return True
        except (ValueError, TypeError):
            return False

    def setup_master_password(self, master_password, confirmation_password):
        self._ensure_app_dirs()
        if self.is_initialized():
            self._audit("initial_setup_rejected", status="failed", reason="already_initialized")
            raise ValueError("Credential manager is already initialized.")
        if not master_password:
            self._audit("initial_setup_rejected", status="failed", reason="empty_master_password")
            raise ValueError("Master password cannot be empty.")
        if master_password != confirmation_password:
            self._audit("initial_setup_rejected", status="failed", reason="password_mismatch")
            raise ValueError("Password mismatch. Please try again.")

        metadata = SecretManagerMetaDataManager()
        metadata.set_master_password(master_password)

        try:
            SerDeUtils.dump(metadata, SECRET_MANAGER_META_DATA)
            CodecUtils.derive_key(master_password, metadata.get_salt())
            SerDeUtils.dump_secrets({}, SECRET_FILE)
        except Exception:
            if SECRET_MANAGER_META_DATA.exists():
                SECRET_MANAGER_META_DATA.unlink()
            raise
        finally:
            CodecUtils.clear_derived_key()

        self._metadata_manager = metadata
        self._secrets = {}
        self._audit("initial_setup_completed")

    def authenticate(self, master_password):
        metadata = self._require_metadata()
        if metadata.clear_expired_lockout():
            self._persist_metadata()

        if metadata.is_locked_out():
            seconds = metadata.get_lockout_remaining_seconds()
            self._audit(
                "authentication_blocked_by_lockout",
                failed_attempts=metadata.get_failed_auth_attempts(),
                lockout_seconds=seconds,
            )
            return False, f"Too many failed attempts. Try again in {seconds} second(s)."

        if not master_password:
            self._audit("authentication_rejected", status="failed", reason="empty_master_password")
            return False, "Master password cannot be empty."

        if metadata.validate_master_password(master_password):
            had_failed_attempts = metadata.get_failed_auth_attempts() > 0
            if had_failed_attempts:
                metadata.reset_failed_auth_attempts()
            CodecUtils.derive_key(master_password, metadata.get_salt())
            try:
                self._load_secrets()
            except ValueError as exc:
                CodecUtils.clear_derived_key()
                self._audit("vault_unlock_failed", status="failed", reason="vault_file_unreadable")
                return False, f"Vault file could not be opened: {exc}"

            # Auto-migrate from legacy flat-file format to SQLite WAL format if needed
            try:
                from dev.abhishekraha.secretmanager.storage.StorageMigrator import StorageMigrator
                migrator = StorageMigrator()
                if migrator.is_migration_needed():
                    mig_res = migrator.migrate(master_password)
                    if mig_res.get("migrated"):
                        self._audit("vault_auto_migrated_to_sqlite", count=mig_res.get("count", 0))
            except Exception as mig_exc:
                # Do not block authentication if migration encountered an issue; legacy vault remains unlocked
                self._audit("vault_auto_migration_warning", status="warning", reason=str(mig_exc))

            if had_failed_attempts:
                self._persist_metadata()
            self._audit("authentication_succeeded", prior_failures=had_failed_attempts)
            return True, "Authentication succeeded."

        seconds = metadata.record_failed_auth_attempt()
        self._persist_metadata()
        if seconds:
            self._audit(
                "authentication_lockout_started",
                status="failed",
                failed_attempts=metadata.get_failed_auth_attempts(),
                lockout_seconds=seconds,
            )
            return False, f"Master password is invalid. Vault locked for {seconds} second(s)."

        remaining = metadata.get_remaining_attempts_before_lockout()
        self._audit(
            "authentication_failed",
            status="failed",
            failed_attempts=metadata.get_failed_auth_attempts(),
            attempts_before_lockout=remaining,
        )
        return False, (
            "Master password is invalid. "
            f"{remaining} attempt(s) remaining before temporary lockout."
        )

    def get_lockout_status(self):
        metadata = self._require_metadata()
        if metadata.clear_expired_lockout():
            self._persist_metadata()
        return {
            "is_locked_out": metadata.is_locked_out(),
            "remaining_seconds": metadata.get_lockout_remaining_seconds(),
            "failed_attempts": metadata.get_failed_auth_attempts(),
            "remaining_attempts_before_lockout": metadata.get_remaining_attempts_before_lockout(),
        }

    def change_master_password(self, current_password, new_password, confirmation_password):
        metadata = self._require_metadata()

        if not current_password:
            self._audit("master_password_change_failed", status="failed", reason="empty_current_password")
            raise ValueError("Current master password cannot be empty.")
        if not new_password:
            self._audit("master_password_change_failed", status="failed", reason="empty_new_password")
            raise ValueError("New master password cannot be empty.")
        if new_password != confirmation_password:
            self._audit("master_password_change_failed", status="failed", reason="password_mismatch")
            raise ValueError("New password and confirmation do not match. Please try again.")
        if current_password == new_password:
            self._audit("master_password_change_failed", status="failed", reason="same_password")
            raise ValueError("New password must be different from the current password.")

        if not metadata.validate_master_password(current_password):
            self._audit("master_password_change_failed", status="failed", reason="invalid_current_password")
            raise ValueError("Current master password is invalid.")

        try:
            # Update password verifier for future authentications
            metadata.set_master_password(new_password)
            self._persist_metadata()
            # A legacy metadata backup would still hold the old password verifier.
            self._remove_stale_metadata_backup()

            # Re-derive key with new password and re-encrypt all secrets
            CodecUtils.clear_derived_key()
            CodecUtils.derive_key(new_password, metadata.get_salt())
            self._persist_secrets()

            self._audit("master_password_changed")
        except Exception:
            self._audit("master_password_change_failed", status="failed", reason="persistence_error")
            raise

    def lock_vault(self):
        had_active_session = self.is_unlocked() or bool(self._secrets)
        self._clear_session()
        if had_active_session:
            self._audit("vault_locked")

    def get_secret(self, secret_name):
        self._require_unlocked()
        return self._secrets.get(secret_name)

    def get_secret_records(self, filter_text=""):
        self._require_unlocked()
        query = (filter_text or "").strip().lower()
        secrets = list(self._secrets.values())
        if query:
            secrets = [
                secret
                for secret in secrets
                if query in " ".join(
                    [
                        secret.get_name().lower(),
                        secret.get_username().lower(),
                        secret.get_url().lower(),
                        secret.get_comments().lower(),
                    ]
                )
            ]
        return sorted(secrets, key=lambda secret: secret.get_name().lower())

    def get_secret_names(self, filter_text=""):
        return [secret.get_name() for secret in self.get_secret_records(filter_text)]

    def generate_password(self, length=PASSWORD_GENERATION_LENGTH):
        if length < 4:
            raise ValueError("Generated passwords must be at least 4 characters long.")
        character_groups = [
            string.ascii_lowercase,
            string.ascii_uppercase,
            string.digits,
            PASSWORD_GENERATION_SYMBOLS,
        ]
        generated_characters = [choice(group) for group in character_groups]
        all_characters = "".join(character_groups)
        generated_characters.extend(choice(all_characters) for _ in range(length - len(generated_characters)))
        SystemRandom().shuffle(generated_characters)
        return "".join(generated_characters)

    def detect_import_format(self, source_path):
        source = Path(source_path)
        if not source.exists():
            raise FileNotFoundError(f"Import file not found: {source}")
        if source.suffix.lower() == ENCRYPTED_BACKUP_FILE_EXTENSION:
            return "encrypted_backup"
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return "csv"
        return "encrypted_backup" if payload.get("format") == ENCRYPTED_BACKUP_FORMAT else "csv"

    def add_secret(
        self,
        name,
        username,
        password,
        url="",
        comments="",
        category="login",
        is_favorite=False,
        totp_secret=None,
        tags=None,
    ):
        self._require_unlocked()
        name = (name or "").strip()
        if not name:
            self._audit("secret_add_failed", status="failed", reason="empty_secret_name")
            raise ValueError("Secret name cannot be empty.")
        if name in self._secrets:
            self._audit("secret_add_failed", status="failed", reason="duplicate_secret_name", secret_name=name)
            raise ValueError("A secret with this name already exists.")
        self._secrets[name] = Secret(
            name=name,
            username=username or "",
            password=password or "",
            url=url or "",
            comments=comments or "",
            category=category or "login",
            is_favorite=bool(is_favorite),
            totp_secret=totp_secret,
            tags=tags or [],
        )
        self._persist_secrets()
        self._audit("secret_added", secret_name=name)

    def bulk_insert_secrets(self, csv_payload):
        self._require_unlocked()

        payload = (csv_payload or "").strip()
        if not payload:
            self._audit("bulk_insert_failed", status="failed", reason="empty_input")
            raise ValueError("Bulk insert input is empty.")

        expected_headers = ["name", "username", "password", "url", "comments"]
        rows = list(csv.reader(io.StringIO(payload)))
        if not rows or not rows[0]:
            self._audit("bulk_insert_failed", status="failed", reason="missing_header")
            raise ValueError("Bulk insert input must include a header row.")

        normalized_headers = [header.strip().lower() for header in rows[0]]
        if normalized_headers != expected_headers:
            self._audit(
                "bulk_insert_failed",
                status="failed",
                reason="invalid_headers",
                provided_headers=normalized_headers,
            )
            raise ValueError(
                "Bulk insert header must be exactly: name,username,password,url,comments"
            )

        prepared_secrets = []
        pending_names = set()
        skipped_blank_rows = 0
        validation_errors = []

        for line_number, row in enumerate(rows[1:], start=2):
            if not row or not any((value or "").strip() for value in row):
                skipped_blank_rows += 1
                continue

            if len(row) > len(expected_headers):
                validation_errors.append(
                    f"Line {line_number}: expected {len(expected_headers)} columns but found {len(row)}."
                )
                continue

            padded_row = row + [""] * (len(expected_headers) - len(row))
            normalized_row = {
                normalized_headers[index]: value
                for index, value in enumerate(padded_row)
            }
            if not any((value or "").strip() for value in normalized_row.values()):
                skipped_blank_rows += 1
                continue

            secret_name = (normalized_row.get("name") or "").strip()
            if not secret_name:
                validation_errors.append(f"Line {line_number}: secret name is required.")
                continue
            if secret_name in self._secrets or secret_name in pending_names:
                validation_errors.append(
                    f"Line {line_number}: a secret named '{secret_name}' already exists."
                )
                continue

            pending_names.add(secret_name)
            prepared_secrets.append(
                Secret(
                    secret_name,
                    normalized_row.get("username", "") or "",
                    normalized_row.get("password", "") or "",
                    normalized_row.get("url", "") or "",
                    normalized_row.get("comments", "") or "",
                )
            )

        if validation_errors:
            self._audit(
                "bulk_insert_failed",
                status="failed",
                reason="validation_error",
                error_count=len(validation_errors),
            )
            raise ValueError("\n".join(validation_errors[:5]))

        for secret in prepared_secrets:
            self._secrets[secret.get_name()] = secret

        if prepared_secrets:
            self._persist_secrets()
            for secret in prepared_secrets:
                self._audit("secret_added", secret_name=secret.get_name())

        summary = {
            "added": len(prepared_secrets),
            "skipped_blank_rows": skipped_blank_rows,
        }
        self._audit("bulk_insert_completed", **summary)
        return summary

    def update_secret(
        self,
        original_name,
        new_name=None,
        username=None,
        password=None,
        url="",
        comments="",
        category=None,
        is_favorite=None,
        totp_secret=None,
        tags=None,
    ):
        self._require_unlocked()
        original_name = (original_name or "").strip()
        if original_name not in self._secrets:
            self._audit("secret_update_failed", status="failed", reason="secret_not_found", secret_name=original_name)
            raise KeyError("Secret not found.")
        target_name = (new_name or "").strip() or original_name
        if target_name != original_name and target_name in self._secrets:
            self._audit(
                "secret_update_failed",
                status="failed",
                reason="duplicate_secret_name",
                secret_name=target_name,
            )
            raise ValueError("A secret with this name already exists.")

        secret = self._secrets.pop(original_name)
        secret.set_name(target_name)
        if username is not None:
            secret.set_username(username or "")
        if password is not None:
            secret.set_password(password or "")
        secret.set_url(url or "")
        secret.set_comments(comments or "")
        if category is not None:
            secret.set_category(category or "login")
        if is_favorite is not None:
            secret.set_favorite(bool(is_favorite))
        if totp_secret is not None:
            secret.set_totp_secret(totp_secret)
        if tags is not None:
            secret.set_tags(tags)
        secret.set_update_date(datetime.now())
        self._secrets[target_name] = secret
        self._persist_secrets()
        self._audit(
            "secret_updated",
            secret_name=target_name,
            previous_secret_name=original_name,
            renamed=target_name != original_name,
        )

    def delete_secret(self, name):
        self._require_unlocked()
        name = (name or "").strip()
        if name not in self._secrets:
            self._audit("secret_delete_failed", status="failed", reason="secret_not_found", secret_name=name)
            raise KeyError("Secret not found.")
        del self._secrets[name]
        self._persist_secrets()
        self._audit("secret_deleted", secret_name=name)

    def export_secrets(self, target_path, overwrite=False):
        self._require_unlocked()
        target = Path(target_path)
        if target.exists() and not overwrite:
            self._audit("secrets_export_failed", status="failed", reason="target_exists", target_path=target)
            raise FileExistsError(f"Target file '{target}' already exists.")
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(EXPECTED_IMPORT_HEADERS)
            for secret in self.get_secret_records():
                writer.writerow(
                    [
                        secret.get_name(),
                        secret.get_username(),
                        secret.get_password(),
                        secret.get_url(),
                        secret.get_comments(),
                        secret.get_create_date().isoformat() if secret.get_create_date() else "",
                        secret.get_update_date().isoformat() if secret.get_update_date() else "",
                    ]
                )
        self._audit("secrets_exported", target_path=target, secret_count=len(self._secrets))
        return target

    def export_encrypted_backup(self, target_path=DEFAULT_ENCRYPTED_BACKUP, backup_password="", overwrite=False):
        self._require_unlocked()
        if not backup_password:
            self._audit("encrypted_backup_export_failed", status="failed", reason="empty_backup_password")
            raise ValueError("Backup password cannot be empty.")

        target = Path(target_path)
        if target.exists() and not overwrite:
            self._audit("encrypted_backup_export_failed", status="failed", reason="target_exists", target_path=target)
            raise FileExistsError(f"Target file '{target}' already exists.")

        backup_bytes = self._build_encrypted_backup_bytes(backup_password)
        SerDeUtils.dump_bytes(backup_bytes, target)
        self._audit("encrypted_backup_exported", target_path=target, secret_count=len(self._secrets))
        return target

    def import_secrets(self, source_path, conflict_strategy="skip", rename_resolver=None):
        self._require_unlocked()
        source = Path(source_path)
        if not source.exists():
            self._audit("secrets_import_failed", status="failed", reason="source_missing", source_path=source)
            raise FileNotFoundError(f"Import file not found: {source}")
        try:
            self._validate_import_options(conflict_strategy, rename_resolver)
        except ValueError as exc:
            self._audit("secrets_import_failed", status="failed", reason=str(exc), source_path=source)
            raise
        with open(source, "r", newline="", encoding="utf-8") as csvfile:
            reader = csv.DictReader(csvfile)
            if not reader.fieldnames or not all(column in reader.fieldnames for column in EXPECTED_IMPORT_HEADERS):
                self._audit("secrets_import_failed", status="failed", reason="invalid_csv_header", source_path=source)
                raise ValueError("CSV format invalid. Expected header: " + ",".join(EXPECTED_IMPORT_HEADERS))
            summary = self._apply_import_records(reader, conflict_strategy, rename_resolver)
        self._audit(
            "secrets_imported",
            source_path=source,
            conflict_strategy=conflict_strategy,
            **summary,
        )
        return summary

    def import_encrypted_backup(self, source_path, backup_password, conflict_strategy="skip", rename_resolver=None):
        self._require_unlocked()
        source = Path(source_path)
        if not source.exists():
            self._audit("encrypted_backup_import_failed", status="failed", reason="source_missing", source_path=source)
            raise FileNotFoundError(f"Import file not found: {source}")
        if not backup_password:
            self._audit("encrypted_backup_import_failed", status="failed", reason="empty_backup_password")
            raise ValueError("Backup password cannot be empty.")
        try:
            self._validate_import_options(conflict_strategy, rename_resolver)
        except ValueError as exc:
            self._audit("encrypted_backup_import_failed", status="failed", reason=str(exc), source_path=source)
            raise

        try:
            decrypted_payload = self._decrypt_encrypted_backup(source, backup_password)
            records = decrypted_payload.get("secrets")
            if not isinstance(records, list):
                raise ValueError("Encrypted backup file is missing secret records.")
            summary = self._apply_import_records(records, conflict_strategy, rename_resolver)
        except ValueError as exc:
            self._audit(
                "encrypted_backup_import_failed",
                status="failed",
                reason=type(exc).__name__,
                source_path=source,
            )
            raise

        self._audit(
            "encrypted_backup_imported",
            source_path=source,
            conflict_strategy=conflict_strategy,
            **summary,
        )
        return summary

    def record_secret_view(self, secret_name):
        self._require_unlocked()
        self._audit("secret_viewed", secret_name=secret_name)

    def record_secret_copy(self, secret_name, field_name="password"):
        self._require_unlocked()
        self._audit(
            "secret_copied_to_clipboard",
            secret_name=secret_name,
            field_name=field_name,
        )

    def record_secret_listing(self, result_count, filter_applied=False):
        self._require_unlocked()
        self._audit(
            "secrets_listed",
            result_count=result_count,
            filter_applied=bool(filter_applied),
        )

    def get_startup_recovery_instructions(self, error):
        message = str(error)
        if "unsupported legacy format" not in message and "Unsupported metadata version" not in message:
            return []

        instructions = [f"Back up the metadata file: {SECRET_MANAGER_META_DATA}"]
        if SECRET_FILE.exists():
            instructions.append(f"This release supports only v4 vault metadata. The current vault path is {SECRET_FILE}.")
            instructions.append(
                f"If this machine was expected to be migrated already, report it as a bug at {BUG_REPORT_URL}."
            )
            return instructions

        instructions.append(f"No vault file was found at {SECRET_FILE}.")
        if DEFAULT_EXPORT_CSV.exists():
            instructions.append(f"A CSV export is available at {DEFAULT_EXPORT_CSV}. Keep this file safe.")
            instructions.append(f"Rename or delete the unsupported metadata file: {SECRET_MANAGER_META_DATA}")
            instructions.append("Run the app again and create a new master password.")
            instructions.append("Use 'Import Secrets (CSV)' and select the CSV export file to restore your entries.")
            return instructions

        instructions.append(f"Rename or delete the unsupported metadata file: {SECRET_MANAGER_META_DATA}")
        instructions.append("Run the app again and create a new master password.")
        instructions.append("Re-enter your secrets manually, because no importable backup was found.")
        return instructions

    def _apply_import_records(self, records, conflict_strategy, rename_resolver):
        imported = 0
        overwritten = 0
        renamed = 0
        skipped = 0
        changes_made = False

        for row in records:
            name = (row.get("name") or "").strip()
            if not name:
                skipped += 1
                continue
            if name in self._secrets:
                if conflict_strategy == "skip":
                    skipped += 1
                    continue
                if conflict_strategy == "rename":
                    original_name = name
                    name = (rename_resolver(name) or "").strip()
                    if not name:
                        skipped += 1
                        continue
                    if name == original_name:
                        overwritten += 1
                    elif name in self._secrets:
                        raise ValueError("Rename conflict resolution must return a unique, non-empty name.")
                    else:
                        renamed += 1
                else:
                    overwritten += 1
            else:
                imported += 1

            self._secrets[name] = Secret(
                name,
                row.get("username", ""),
                row.get("password", ""),
                row.get("url", ""),
                row.get("comments", ""),
                create_date=_parse_datetime(row.get("created_at")) or datetime.now(),
                update_date=_parse_datetime(row.get("updated_at")),
            )
            changes_made = True

        if changes_made:
            self._persist_secrets()

        return {
            "imported": imported,
            "overwritten": overwritten,
            "renamed": renamed,
            "skipped": skipped,
            "changes_made": changes_made,
        }

    def _build_encrypted_backup_bytes(self, backup_password):
        backup_salt = token_bytes(16)
        backup_key = CodecUtils.build_vault_key(backup_password, backup_salt)
        secret_records = [secret.to_dict() for secret in self.get_secret_records()]
        plaintext_payload = json.dumps(
            {
                "secrets": secret_records,
                "exported_at": datetime.now().isoformat(),
            }
        ).encode("utf-8")
        encrypted_payload = CodecUtils.encrypt_with_key(plaintext_payload, backup_key, is_file=True)
        backup_wrapper = {
            "format": ENCRYPTED_BACKUP_FORMAT,
            "version": ENCRYPTED_BACKUP_VERSION,
            "created_at": datetime.now().isoformat(),
            "salt": urlsafe_b64encode(backup_salt).decode("ascii"),
            "ciphertext": encrypted_payload.decode("ascii"),
        }
        return json.dumps(backup_wrapper, indent=2).encode("utf-8")

    def _decrypt_encrypted_backup(self, source, backup_password):
        backup_wrapper = self._load_backup_container(source)
        try:
            backup_salt = urlsafe_b64decode(backup_wrapper["salt"].encode("ascii"))
        except Exception as exc:
            raise ValueError("Encrypted backup file is unreadable or corrupt.") from exc

        try:
            backup_key = CodecUtils.build_vault_key(backup_password, backup_salt)
            decrypted_bytes = CodecUtils.decrypt_with_key(
                backup_wrapper["ciphertext"].encode("ascii"),
                backup_key,
                is_file=True,
            )
            return json.loads(decrypted_bytes.decode("utf-8"))
        except ValueError as exc:
            if str(exc) == "Unable to decrypt data with the supplied password.":
                raise ValueError("Backup password is invalid or the encrypted backup file is corrupt.") from exc
            raise ValueError("Encrypted backup file is unreadable or corrupt.") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Encrypted backup file is unreadable or corrupt.") from exc

    def _load_backup_container(self, source):
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Encrypted backup file is unreadable or corrupt.") from exc

        if payload.get("format") != ENCRYPTED_BACKUP_FORMAT or payload.get("version") != ENCRYPTED_BACKUP_VERSION:
            raise ValueError("Encrypted backup file is unreadable or corrupt.")
        if not payload.get("salt") or not payload.get("ciphertext"):
            raise ValueError("Encrypted backup file is unreadable or corrupt.")
        return payload

    def _validate_import_options(self, conflict_strategy, rename_resolver):
        if conflict_strategy not in {"skip", "overwrite", "rename"}:
            raise ValueError("Unsupported conflict strategy.")
        if conflict_strategy == "rename" and rename_resolver is None:
            raise ValueError("A rename resolver is required for rename conflict strategy.")

    def _load_secrets(self):
        if VAULT_DB_FILE.exists():
            storage = SqliteVaultStorage(VAULT_DB_FILE)
            self._secrets = storage.get_all_secrets(CodecUtils.get_derived_key())
            return

        if not SECRET_FILE.exists():
            SerDeUtils.dump_secrets({}, SECRET_FILE)
        self._secrets = SerDeUtils.load_secrets(SECRET_FILE)

    def _persist_metadata(self):
        metadata = self._require_metadata()
        SerDeUtils.dump(metadata, SECRET_MANAGER_META_DATA)
        if VAULT_DB_FILE.exists():
            try:
                storage = SqliteVaultStorage(VAULT_DB_FILE)
                if storage.get_vault_meta():
                    storage.update_vault_meta(
                        lockout_data={
                            "failed_auth_attempts": metadata.get_failed_auth_attempts(),
                            "lockout_until": (
                                metadata._lockout_until.isoformat()
                                if metadata._lockout_until
                                else None
                            ),
                        },
                        preferred_ui=metadata.get_preferred_ui(),
                    )
            except Exception:
                pass

    def get_ui_preference(self) -> str:
        """
        Retrieves the preferred UI mode ('modern' or 'classic').
        Checks SQLite storage first, then metadata file, defaulting to 'modern'.
        """
        if VAULT_DB_FILE.exists():
            try:
                storage = SqliteVaultStorage(VAULT_DB_FILE)
                return storage.get_ui_preference()
            except Exception:
                pass

        if self._metadata_manager is not None:
            return self._metadata_manager.get_preferred_ui()

        if SECRET_MANAGER_META_DATA.exists():
            try:
                meta = SerDeUtils.load(SECRET_MANAGER_META_DATA)
                return meta.get_preferred_ui()
            except Exception:
                pass

        return "modern"

    def set_ui_preference(self, ui_type: str) -> None:
        """
        Sets the preferred UI mode ('modern' or 'classic') in both SQLite storage
        and metadata file.
        """
        if ui_type not in ("modern", "classic"):
            raise ValueError(f"Invalid UI preference: {ui_type}. Expected 'modern' or 'classic'.")

        # 1. Update in-memory metadata manager if present
        if self._metadata_manager is not None:
            self._metadata_manager.set_preferred_ui(ui_type)
            SerDeUtils.dump(self._metadata_manager, SECRET_MANAGER_META_DATA)
        elif SECRET_MANAGER_META_DATA.exists():
            try:
                meta = SerDeUtils.load(SECRET_MANAGER_META_DATA)
                meta.set_preferred_ui(ui_type)
                SerDeUtils.dump(meta, SECRET_MANAGER_META_DATA)
            except Exception:
                pass

        # 2. Update SQLite database
        self._ensure_app_dirs()
        storage = SqliteVaultStorage(VAULT_DB_FILE)
        storage.set_ui_preference(ui_type)

        self._audit("ui_preference_changed", preferred_ui=ui_type)

    def _persist_secrets(self):
        self._require_unlocked()
        if VAULT_DB_FILE.exists():
            storage = SqliteVaultStorage(VAULT_DB_FILE)
            dek = CodecUtils.get_derived_key()
            blind_key = CodecUtils.derive_blind_index_key(dek)
            # Sync any new or modified secrets
            # To handle deletes correctly, clear secrets table and re-save
            with storage._get_connection() as conn:
                conn.execute("DELETE FROM secrets;")
            for s in self._secrets.values():
                storage.save_secret(s, dek, blind_key)
            return

        SerDeUtils.dump_secrets(self._secrets, SECRET_FILE)

    def _ensure_app_dirs(self):
        APP_HOME_DIR.mkdir(parents=True, exist_ok=True)
        APP_CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    def reset_vault_and_wipe_all(self):
        """
        Wipes out all stored credentials, metadata, SQLite database, and temporary backups,
        clearing the session so the user can start completely fresh.
        """
        targets = [
            SECRET_FILE,
            VAULT_DB_FILE,
            SECRET_MANAGER_META_DATA,
            Path(f"{VAULT_DB_FILE}-wal"),
            Path(f"{VAULT_DB_FILE}-shm"),
            SECRET_FILE.with_suffix(".secret.backup"),
            SECRET_MANAGER_META_DATA.with_suffix(".metadata.backup"),
        ]
        # Also clean up any other matching .scmdb-wal, .scmdb-shm or .backup files in app dirs
        if APP_HOME_DIR.exists():
            for p in APP_HOME_DIR.glob("*.scmdb*"):
                targets.append(p)
            for p in APP_HOME_DIR.glob("*.backup"):
                targets.append(p)
        if APP_CONFIG_DIR.exists():
            for p in APP_CONFIG_DIR.glob("*.backup"):
                targets.append(p)

        for path in set(targets):
            try:
                if path.is_file():
                    path.unlink()
            except OSError:
                pass

        self._clear_session()
        self._metadata_manager = None
        self._audit("vault_wiped", reason="user_requested_after_failed_auth")
        self.initialize()

    def _clear_session(self):
        self._secrets = {}
        CodecUtils.clear_derived_key()

    def _remove_stale_metadata_backup(self):
        """Removes a legacy metadata backup once active metadata is present.

        The backup holds the same salt and password verifier as `.metadata`, so keeping
        it only duplicates password-verification material and can preserve an old
        verifier after a master-password change.
        """
        if not SECRET_MANAGER_META_DATA.exists():
            return
        backup_path = SECRET_MANAGER_META_DATA.with_suffix(".metadata.backup")
        if not backup_path.exists():
            return
        try:
            backup_path.unlink()
        except OSError:
            pass

    def _restore_metadata_from_backup_if_needed(self):
        """
        Repairs older migration states that renamed .metadata to .metadata.backup.

        Older releases renamed .metadata to .metadata.backup after SQLite migration,
        leaving no active metadata file. Restore it when the SQLite vault already exists,
        then remove the backup so only one copy of the verifier remains.
        """
        backup_path = SECRET_MANAGER_META_DATA.with_suffix(".metadata.backup")
        if SECRET_MANAGER_META_DATA.exists():
            self._remove_stale_metadata_backup()
            return False
        if not backup_path.exists() or not VAULT_DB_FILE.exists():
            return False
        try:
            metadata = SerDeUtils.load(backup_path)
            SerDeUtils.dump(metadata, SECRET_MANAGER_META_DATA)
        except Exception:
            return False
        self._remove_stale_metadata_backup()
        return True

    def _require_metadata(self):
        if self._metadata_manager is None:
            self._restore_metadata_from_backup_if_needed()
            if SECRET_MANAGER_META_DATA.exists():
                try:
                    self._metadata_manager = SerDeUtils.load(SECRET_MANAGER_META_DATA)
                except Exception:
                    self._metadata_manager = None
        if self._metadata_manager is None:
            raise RuntimeError("Credential manager metadata has not been initialized.")
        return self._metadata_manager

    def _require_unlocked(self):
        if not self.is_unlocked():
            raise RuntimeError("Master password has not been authenticated.")

    def _audit(self, action_name, status="success", **details):
        audit_action(
            action_name,
            client=self._client_name,
            status=status,
            **details,
        )


def _parse_datetime(value):
    if not value:
        return None
    return datetime.fromisoformat(value)
