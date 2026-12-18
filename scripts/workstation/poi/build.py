"""Собирает автономный компонент чтения Office на целевой ОС из JDK 21 и Maven 3.9."""

import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / ".cache" / "poi"


def main() -> None:
    """Готовит локальный runtime, сохраняя лицензионные файлы модулей JDK и библиотек."""
    java = Path(os.environ["JAVA_HOME"]) / "bin"
    maven = shutil.which("mvn")
    if not maven:
        raise RuntimeError("Добавь Maven 3.9 в PATH")
    CACHE.mkdir(parents=True, exist_ok=True)
    destination = Path(os.environ.get("DOCUMENT_POI_HOME", CACHE / "bundle")).resolve()
    if destination.exists():
        raise FileExistsError("Для новой сборки задай свободный путь DOCUMENT_POI_HOME")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        output = Path(tmp)
        lib = output / "lib"
        subprocess.run(
            [
                maven,
                "-B",
                "-f",
                str(HERE / "pom.xml"),
                f"-Dmaven.repo.local={CACHE / 'repo'}",
                "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies",
                f"-DoutputDirectory={lib}",
            ],
            check=True,
        )
        subprocess.run(
            [
                java / "javac",
                "--release",
                "21",
                "-encoding",
                "UTF-8",
                "-cp",
                str(lib / "*"),
                "-d",
                lib,
                HERE / "OfficeReader.java",
            ],
            check=True,
        )
        subprocess.run(
            [
                java / "jlink",
                "--add-modules",
                "java.desktop,java.logging,java.management,java.naming,java.xml,jdk.charsets,jdk.unsupported",
                "--strip-debug",
                "--no-header-files",
                "--no-man-pages",
                "--output",
                output / "runtime",
            ],
            check=True,
        )
        subprocess.run(
            [output / "runtime/bin/java", "-cp", f"{lib}{os.pathsep}{lib / '*'}", "OfficeReader"], check=True
        )
        output.rename(destination)
    print(destination)


if __name__ == "__main__":
    main()
