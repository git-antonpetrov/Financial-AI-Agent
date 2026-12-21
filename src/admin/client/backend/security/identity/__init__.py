"""Предоставляет операции с удостоверением рабочей станции."""

from .enrollment import get_active_windows_identity, get_enrollment_status, install_response, prepare_request
from .renewal import renew_windows_identity
from .state import EnrollmentError, WindowsIdentity
from .windows_keys import sign_with_windows_identity, windows_system_binary

__all__ = [
    "EnrollmentError",
    "WindowsIdentity",
    "get_active_windows_identity",
    "get_enrollment_status",
    "install_response",
    "prepare_request",
    "renew_windows_identity",
    "sign_with_windows_identity",
    "windows_system_binary",
]
