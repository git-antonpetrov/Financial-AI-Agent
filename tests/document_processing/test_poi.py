"""Проверяет изолированную Java и прямое чтение Office без установленного офисного пакета."""

from io import BytesIO
import os
from pathlib import Path
import subprocess

import pytest

from src.admin.document_processing.extractors.poi import bundle_path, extract


def test_missing_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Исключает неявный переход на произвольную Java из PATH."""
    monkeypatch.setenv("DOCUMENT_POI_HOME", str(tmp_path))
    with pytest.raises(FileNotFoundError, match="Apache POI"):
        list(extract(tmp_path / "test.doc", "doc"))
    with pytest.raises(ValueError):
        list(extract(tmp_path / "test.txt", "txt"))


@pytest.fixture(scope="module")
def samples(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Создаёт синтетические документы с помощью POI на машине сборки."""
    lib = bundle_path() / "lib"
    if not (lib / "OfficeReader.class").is_file() or not os.getenv("JAVA_HOME"):
        pytest.skip("Для создания образцов нужны JDK 21 и сборка scripts/workstation/poi/build.py")
    folder = tmp_path_factory.mktemp("poi")
    source = folder / "Examples.java"
    source.write_text("""
import java.nio.file.*;
import org.apache.poi.hssf.usermodel.HSSFWorkbook;
import org.apache.poi.hslf.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.apache.poi.xslf.usermodel.XMLSlideShow;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
class Examples {
    public static void main(String[] args) throws Exception {
        try (var ppt = new HSLFSlideShow(); var out = Files.newOutputStream(Path.of("test.ppt"))) {
            var slide = ppt.createSlide();
            var box = new HSLFTextBox();
            box.setText("sample");
            slide.addShape(box);
            ppt.write(out);
        }
        try (var ppt = new XMLSlideShow(); var out = Files.newOutputStream(Path.of("test.pptx"))) {
            ppt.createSlide().createTextBox().setText("sample");
            ppt.write(out);
        }
        try (var doc = new XWPFDocument(); var out = Files.newOutputStream(Path.of("test.docx"))) {
            doc.createParagraph().createRun().setText("sample");
            doc.write(out);
        }
        try (var book = new HSSFWorkbook(); var out = Files.newOutputStream(Path.of("test.xls"))) {
            book.createSheet().createRow(0).createCell(1).setCellValue("sample");
            book.write(out);
        }
        try (var book = new XSSFWorkbook(); var out = Files.newOutputStream(Path.of("test.xlsx"))) {
            book.createSheet().createRow(0).createCell(1).setCellValue("sample");
            book.write(out);
        }
    }
}
""", encoding="utf-8")
    java = Path(os.environ["JAVA_HOME"]) / "bin" / "java"
    subprocess.run([java, "-cp", str(lib / "*"), source], check=True, cwd=folder, timeout=60)
    return folder


@pytest.mark.parametrize("fmt", ["xls", "ppt", "xlsx", "pptx", "docx"])
def test_poi_reader(samples: Path, fmt: str) -> None:
    """Проверяет текст, адрес и сохранение пустой первой колонки."""
    from src.admin.document_processing.pipeline.runner import extract_file

    path = samples / f"test.{fmt}"
    blocks = list(extract(path, fmt))
    block = next(b for b in blocks if "sample" in b.raw_text)
    assert block.source_address
    if fmt.startswith("xls"):
        assert block.table.columns == 2 and block.table.cells[0].column == 1
    if fmt in ("xls", "ppt"):
        assert extract_file(path, BytesIO()).actual_format == fmt


def test_damaged_doc(samples: Path) -> None:
    """Проверяет контролируемый отказ отдельной JVM при повреждении документа."""
    path = samples / "broken.doc"
    path.write_bytes(b"broken")
    with pytest.raises(ValueError, match="Apache POI"):
        list(extract(path, "doc"))
