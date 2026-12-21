"""Запускает локальный API администратора из исходников или сборки Windows."""

import argparse
import os
import sys
from pathlib import Path


def _set_windows_app_id() -> None:
    """Привязывает локальный процесс к идентификатору клиентского приложения Windows."""
    app_id = os.environ.pop("FINANCIAL_ADMIN_APP_ID", "")
    if sys.platform != "win32" or not app_id:
        return

    import ctypes

    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p(app_id))


def main() -> None:
    """Готовит потоки PyInstaller и извлекает секрет до запуска дочерних процессов."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    secret = os.environ.pop("SIDECAR_IPC_SECRET", "").strip()
    if not secret:
        raise SystemExit(1)
    if not __package__ and not hasattr(sys, "_MEIPASS"):
        sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.ipc.server import serve

    _set_windows_app_id()
    parser = argparse.ArgumentParser(description="Financial Admin Client Sidecar")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--mode", choices=("managed", "standalone"), default="standalone")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535")
    serve(create_app(secret), args.port, managed=args.mode == "managed")


if __name__ == "__main__":
    main()
