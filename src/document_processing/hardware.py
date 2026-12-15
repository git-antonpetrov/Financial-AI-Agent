"""Описывает условия выполнения задания без идентификаторов устройства."""

from typing import Literal

from .models import Record


class ExecutionProfile(Record):
    """Отмечает место обработки и вычислительное устройство."""

    location: Literal["local", "server"]
    device: Literal["cpu", "gpu"] = "cpu"
