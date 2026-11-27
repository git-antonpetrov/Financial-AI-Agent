"""Предоставляет внутрипроцессную точку входа рантайма финансового агента."""

from .supervisor import Supervisor, SupervisorResult

__all__ = ["Supervisor", "SupervisorResult"]
