import os
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from src.admin.document_processing.contracts.upload import Receipt

try:
    from src.admin.client.backend.core.crypto.windows_enrollment import get_active_windows_identity
    from src.admin.client.backend.core.crypto.windows_mtls import WindowsMtlsSession
except ImportError:
    from core.crypto.windows_enrollment import get_active_windows_identity
    from core.crypto.windows_mtls import WindowsMtlsSession

from src.common.logging import log_warning

try:
    from src.admin.client.backend.core.crypto import (
        HardwareSigningBridge,
        WindowsCertificateStoreError,
        ZeroTrustClientSigner,
        export_windows_cert_to_cache,
        find_client_cert_in_windows_store,
        find_root_ca_in_windows_store,
        get_windows_cert_store_help_message,
    )
except ImportError:
    try:
        from core.crypto import (
            HardwareSigningBridge,
            WindowsCertificateStoreError,
            ZeroTrustClientSigner,
            export_windows_cert_to_cache,
            find_client_cert_in_windows_store,
            find_root_ca_in_windows_store,
            get_windows_cert_store_help_message,
        )
    except ImportError:
        HardwareSigningBridge = None
        ZeroTrustClientSigner = None
        find_root_ca_in_windows_store = None
        find_client_cert_in_windows_store = None
        export_windows_cert_to_cache = None
        WindowsCertificateStoreError = RuntimeError

        def get_windows_cert_store_help_message(x):
            return "Сертификаты Zero-Trust не найдены"


class DocumentPipeline:
    """Отправляет документы по mTLS и проверяет цифровые подписи квитанций."""

    def __init__(
        self,
        server_url: str,
        admin_token: str,
        ca_cert_path: str | None = None,
        client_cert_path: str | None = None,
        client_key_path: str | None = None,
        signer: Any | None = None,
        use_zero_trust: bool = True,
    ) -> None:
        """
        Инициализирует экземпляр пайплайна с параметрами подключения к серверу по mTLS.

        Аргументы:
            server_url: Базовый URL сервера, например https://api.my-vps.com.
            admin_token: JWT администратора для авторизации запросов.
            ca_cert_path: Путь к доверенному корневому сертификату ca.crt.
            client_cert_path: Путь к клиентскому сертификату mTLS admin_client.crt.
            client_key_path: Путь к приватному ключу клиента admin_client.key.
            signer: Экземпляр клиента цифровой подписи.
            use_zero_trust (bool): Использовать защищенный эндпоинт /api/v2/rag/uploads с цифровой подписью
        """
        self.server_url = server_url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {admin_token}"}
        self.use_zero_trust = True  # Zero-Trust PKI режим является единственным и обязательным
        self._windows_identity = get_active_windows_identity()

        # Zero-Trust mTLS & PKI конфигурация
        self.ca_cert_path = ca_cert_path or os.getenv("CA_CERT_PATH")
        if not self.ca_cert_path or not os.path.exists(self.ca_cert_path):
            for default_ca in ["./certs/ca.crt", "/certs/ca.crt", "certs/ca.crt"]:
                if os.path.exists(default_ca):
                    self.ca_cert_path = default_ca
                    break

        if not self.ca_cert_path or not os.path.exists(self.ca_cert_path):
            if find_root_ca_in_windows_store and export_windows_cert_to_cache:
                win_ca = find_root_ca_in_windows_store()
                if win_ca:
                    self.ca_cert_path = export_windows_cert_to_cache(win_ca[0], "windows_root_ca.crt")

        self.client_cert_path = client_cert_path or os.getenv("ADMIN_CLIENT_CERT_PATH")
        if not self.client_cert_path or not os.path.exists(self.client_cert_path):
            for default_cert in [
                "./certs/admin_client.crt",
                "/certs/admin_client.crt",
                "certs/admin_client.crt",
            ]:
                if os.path.exists(default_cert):
                    self.client_cert_path = default_cert
                    break

        if not self.client_cert_path or not os.path.exists(self.client_cert_path):
            if find_client_cert_in_windows_store and export_windows_cert_to_cache:
                win_client = find_client_cert_in_windows_store()
                if win_client:
                    self.client_cert_path = export_windows_cert_to_cache(win_client[0], "windows_admin_client.crt")

        self.client_key_path = client_key_path or os.getenv("ADMIN_CLIENT_KEY_PATH")
        if not self.client_key_path or not os.path.exists(self.client_key_path):
            for default_key in [
                "./certs/admin_client.key",
                "/certs/admin_client.key",
                "certs/admin_client.key",
            ]:
                if os.path.exists(default_key):
                    self.client_key_path = default_key
                    break

        # Настройка защищенной сессии requests с mTLS
        self.session = WindowsMtlsSession(lambda: self._windows_identity)
        if self.ca_cert_path and os.path.exists(self.ca_cert_path):
            self.session.verify = self.ca_cert_path
        if (
            self.client_cert_path
            and self.client_key_path
            and os.path.exists(self.client_cert_path)
            and os.path.exists(self.client_key_path)
        ):
            self.session.cert = (self.client_cert_path, self.client_key_path)

        # Инициализация ZeroTrustClientSigner
        if signer is not None:
            self.signer = signer
        elif self._windows_identity is not None:
            if ZeroTrustClientSigner is None:
                raise RuntimeError("Подпись документов ключом Windows недоступна.")
            self.signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=self._windows_identity)
        elif ZeroTrustClientSigner is not None and self.use_zero_trust:
            try:
                has_key_file = bool(self.client_key_path and os.path.exists(self.client_key_path))
                is_hw_available = bool(
                    HardwareSigningBridge is not None and HardwareSigningBridge.is_tpm_available()
                )
                signer_mode = "hardware" if is_hw_available else ("software" if has_key_file else "hardware")
                self.signer = ZeroTrustClientSigner(
                    mode=signer_mode,
                    cert_path=self.client_cert_path,
                    key_path=self.client_key_path,
                    ca_cert_path=self.ca_cert_path,
                )
            except Exception as e:
                log_warning(
                    "Pipeline",
                    f"Не удалось инициализировать ZeroTrustClientSigner: {e}",
                )
                self.signer = None
        else:
            self.signer = None

    def upload_document_v2(
        self,
        original: Path,
        *,
        upload_id: str,
        actual_format: str,
        artifact: Path | None = None,
        pipeline_version: str | None = None,
        document_id: str | None = None,
    ) -> "Receipt":
        """Передаёт оригинал и необязательный результат, продолжая загрузку по сохранённому upload_id."""
        from src.admin.client.backend.document_upload import UploadClient

        if self.signer is None:
            raise RuntimeError("Для загрузки v2 требуется подпись документа.")
        client = UploadClient(self.server_url, self.session, self.headers, self.signer)
        client.pending_dir = Path.home() / ".financial-ai-agent" / "pending-receipts"
        return client.upload(original, upload_id, actual_format, artifact, pipeline_version, document_id)
