"""Отключает сеть в дочерних процессах обработки документов."""

import errno
import os
import socket
import sys


def _deny_network(event: str, args: tuple) -> None:
    """Запрещает разрешение имён и исходящие соединения через Python."""
    if event.startswith("socket.get") or event in {"socket.connect", "socket.sendto", "socket.sendmsg"}:
        raise PermissionError(errno.EPERM, "Сеть обработчика отключена")
    if event == "socket.__new__" and args[1] in {socket.AF_INET, socket.AF_INET6}:
        raise PermissionError(errno.EPERM, "Сеть обработчика отключена")


def _linux_filter() -> None:
    """Дополнительно запрещает создание сетевых сокетов в нативных библиотеках Linux."""
    import ctypes as c

    try:
        lib = c.CDLL("libseccomp.so.2")
    except OSError:
        return

    class Compare(c.Structure):
        _fields_ = [("arg", c.c_uint), ("op", c.c_int), ("value", c.c_uint64), ("mask", c.c_uint64)]

    lib.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(lib.seccomp_init(c.c_uint32(0x7FFF0000)))  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("Не создан фильтр seccomp")
    try:
        syscall = lib.seccomp_syscall_resolve_name(b"socket")
        # SCMP_CMP_NE оставляет доступными только локальные сокеты AF_UNIX.
        condition = Compare(0, 1, socket.AF_UNIX, 0)
        deny = 0x00050000 | errno.EPERM
        if (
            syscall < 0
            or lib.seccomp_rule_add_array(ctx, deny, syscall, 1, c.byref(condition))
            or lib.seccomp_load(ctx)
        ):
            raise RuntimeError("Не удалось запретить сетевые сокеты")
    finally:
        lib.seccomp_release(ctx)


def offline() -> None:
    """Применяет необратимые ограничения только внутри одноразового процесса.

    Сохраняет пути llama-mtmd-cli и его библиотек, чтобы каскад мог запустить CLI
    после изоляции. Секреты и сетевые переменные из окружения удаляются.
    """
    allowed = {
        "PATH",
        "HOME",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMFILES",
        "PROGRAMDATA",
        "LANG",
        "LC_ALL",
        "DOCUMENT_POI_HOME",
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "FAA_LLAMA_MTMD",
        "LD_LIBRARY_PATH",
    }
    for name in tuple(os.environ):
        if name.upper() not in allowed:
            del os.environ[name]
    os.environ.update(
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        HF_DATASETS_OFFLINE="1",
        HF_HUB_DISABLE_TELEMETRY="1",
        TOKENIZERS_PARALLELISM="false",
    )
    sys.addaudithook(_deny_network)
    if sys.platform == "linux":
        _linux_filter()
