"""Готовит выделенную сессию подписанной загрузки."""

from collections.abc import Callable
from pathlib import Path

from ..security.identity import WindowsIdentity
from ..security.mtls import WindowsMtlsSession, configure_mtls
from ..security.signing.signer import ZeroTrustClientSigner
from .upload import UploadClient


def create_upload_client(
    url: str,
    token: str,
    identity: WindowsIdentity | None,
    refresh_auth: Callable[[], str | None] | None = None,
) -> UploadClient:
    """Закрепляет за загрузкой одно удостоверение для транспорта и подписи."""
    session = WindowsMtlsSession(lambda: identity)
    try:
        if identity is not None:
            signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
        else:
            ca, cert, _ = configure_mtls(session)
            if not ca or not cert:
                raise ValueError("Не найдены сертификаты для загрузки.")
            signer = ZeroTrustClientSigner(mode="hardware", cert_path=cert, ca_cert_path=ca)
        client = UploadClient(
            url.rstrip("/"),
            session,
            {"Authorization": f"Bearer {token}"},
            signer,
            refresh_auth=refresh_auth,
        )
        client.pending_dir = Path.home() / ".financial-ai-agent" / "pending-receipts"
        return client
    except BaseException:
        session.close()
        raise
