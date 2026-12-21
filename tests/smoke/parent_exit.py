"""Проверяет завершение упакованного sidecar при аварии оболочки."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import psutil


def check(host: Path, env: dict[str, str] | None = None) -> None:
    """Завершает оболочку после снимка и проверяет всё дерево дочернего процесса."""
    with subprocess.Popen([host, "--hold"], stdout=subprocess.PIPE, text=True, env=env) as parent:
        try:
            assert parent.stdout is not None
            line = parent.stdout.readline().strip()
            if not line.startswith("SIDECAR_PID="):
                raise RuntimeError("Оболочка не получила снимок")
            child = psutil.Process(int(line.split("=")[1]))
            if child.ppid() != parent.pid:
                raise RuntimeError("Неверный родитель sidecar")
            tree = [child, *child.children(recursive=True)]
        finally:
            parent.kill()
            parent.wait(timeout=5)
        _, alive = psutil.wait_procs(tree, timeout=12)
        if alive:
            for process in alive:
                process.kill()
            raise RuntimeError("После выхода оболочки остались дочерние процессы")


def check_windows(sidecar: Path) -> None:
    """Запускает собранный Windows sidecar с учебными сертификатами во временной копии оболочки."""
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tests.smoke.smoke_workstation import _certificates

    with TemporaryDirectory() as directory:
        root = Path(directory)
        host = root / "host"
        shutil.copytree("src/admin/client/frontend/smoke/bin/Release/net10.0", host)
        (host / "backend").mkdir(exist_ok=True)
        shutil.copy(sidecar, host / "backend/FinancialAdmin.exe")
        env = {**os.environ, "FAA_WORKSTATION_ROOT": str(root / "workstation")}
        for key in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP"):
            env[key] = directory
        _certificates(root, env)
        exe = host / "FinancialAdmin.Smoke.exe"
        subprocess.run([exe], env=env, check=True, timeout=90)
        check(exe, env)


if __name__ == "__main__":
    if sys.argv[1] == "--windows-sidecar":
        check_windows(Path(sys.argv[2]).resolve(strict=True))
    else:
        check(Path(sys.argv[1]).resolve(strict=True))
