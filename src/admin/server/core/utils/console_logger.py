"""
Модуль обратной совместимости консольного логирования для admin_server.
Делегирует вызовы в стандартизированный общий пакет src.common.logging.
"""

try:
    from src.common.logging import (
        log_error,
        log_info,
        log_success,
        log_warning,
    )
except ImportError:
    from common.logging import (
        log_error,
        log_info,
        log_success,
        log_warning,
    )

__all__ = [
    "log_error",
    "log_info",
    "log_success",
    "log_warning",
]
