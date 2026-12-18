import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.apache.poi.hwpf.HWPFDocument;
import org.apache.poi.hwpf.usermodel.Range;
import org.apache.poi.hslf.usermodel.HSLFSlideShow;
import org.apache.poi.hssf.usermodel.HSSFWorkbook;
import org.apache.poi.sl.usermodel.*;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.xslf.usermodel.XMLSlideShow;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.apache.poi.xwpf.usermodel.*;

/** Выдаёт по одной строке блока. Поля содержимого кодируются отдельно от служебных разделителей. */
public final class OfficeReader {
    private static final Base64.Encoder ENCODER = Base64.getEncoder();
    private static final PrintStream OUTPUT = System.out;

    private static void emit(String kind, String address, String... cells) {
        var line = new StringBuilder(kind).append('\t').append(address);
        for (String cell : cells) {
            line.append('\t').append(ENCODER.encodeToString(cell.getBytes(StandardCharsets.UTF_8)));
            if (line.length() > 8_000_000) throw new IllegalArgumentException("oversized block");
        }
        OUTPUT.println(line);
        if (OUTPUT.checkError()) throw new IllegalStateException("closed pipe");
    }

    private static String clean(String value) {
        return value.replace("\u0007", "").strip();
    }

    private static void binaryWord(HWPFDocument doc) {
        Range body = doc.getRange();
        for (int i = 0; i < body.numParagraphs(); i++) {
            var p = body.getParagraph(i);
            if (p.isInTable()) {
                var table = body.getTable(p);
                for (int r = 0; r < table.numRows(); r++) {
                    var row = table.getRow(r);
                    String[] cells = new String[row.numCells()];
                    for (int c = 0; c < cells.length; c++) cells[c] = clean(row.getCell(c).text());
                    if (cells.length > 0) emit("table", "table/" + i + "/" + r, cells);
                }
                i += Math.max(1, table.numParagraphs()) - 1;
                continue;
            }
            String type = p.isInList() ? "list_item" : p.getStyleIndex() >= 1 && p.getStyleIndex() <= 9
                ? "heading" : "text";
            emit(type, "paragraph/" + i, clean(p.text()));
        }
        var notes = doc.getFootnoteRange();
        if (notes != null) emit("footnote", "footnotes", clean(notes.text()));
        int i = 0;
        for (var picture : doc.getPicturesTable().getAllPictures()) {
            emit("image", "picture/" + i++, "[изображение] " + Objects.toString(picture.getDescription(), ""));
        }
    }

    private static void word(XWPFDocument doc) {
        int index = 0;
        for (var item : doc.getBodyElements()) {
            String path = "body/" + index++;
            if (item instanceof XWPFParagraph p) {
                String style = Objects.toString(p.getStyle(), "").toLowerCase(Locale.ROOT);
                String type = p.getNumID() != null ? "list_item" : style.startsWith("heading") ? "heading"
                    : style.contains("caption") ? "caption" : "text";
                emit(type, path, p.getText());
            } else if (item instanceof XWPFTable table) {
                int r = 0;
                for (var row : table.getRows()) {
                    String[] cells = row.getTableCells().stream().map(XWPFTableCell::getText).toArray(String[]::new);
                    if (cells.length > 0) emit("table", path + "/" + r++, cells);
                }
            }
        }
        for (var note : doc.getFootnotes()) {
            for (var p : note.getParagraphs()) emit("footnote", "footnotes/" + index++, p.getText());
        }
        for (var picture : doc.getAllPictures()) emit("image", "picture/" + index++, "[изображение]");
        for (var link : doc.getHyperlinks()) emit("text", "link/" + index++, link.getURL());
    }

    private static void sheets(Workbook book) {
        var formatter = new DataFormatter(Locale.ROOT);
        int index = 0;
        for (var sheet : book) {
            String path = "sheet/" + index++;
            emit("heading", path, sheet.getSheetName());
            for (var row : sheet) {
                if (row.getLastCellNum() < 1) continue;
                String[] cells = new String[row.getLastCellNum()];
                Arrays.fill(cells, "");
                for (var cell : row) {
                    String value = formatter.formatCellValue(cell);
                    if (cell.getHyperlink() != null) value += " " + cell.getHyperlink().getAddress();
                    cells[cell.getColumnIndex()] = value;
                }
                emit("table", path + "/" + row.getRowNum(), cells);
            }
        }
        for (var picture : book.getAllPictures()) emit("image", "picture/" + index++, "[изображение]");
    }

    private static void shapes(List<? extends Shape<?, ?>> items, String prefix) {
        int i = 0;
        for (var item : items) {
            String path = prefix + "/" + i++;
            if (item instanceof TableShape<?, ?> table) {
                for (int r = 0; r < table.getNumberOfRows(); r++) {
                    String[] cells = new String[table.getNumberOfColumns()];
                    for (int c = 0; c < cells.length; c++) {
                        var cell = table.getCell(r, c);
                        cells[c] = cell == null ? "" : cell.getText();
                    }
                    if (cells.length > 0) emit("table", path + "/" + r, cells);
                }
            } else if (item instanceof PictureShape<?, ?>) {
                emit("image", path, "[изображение]");
            } else if (item instanceof TextShape<?, ?> text) {
                for (var p : text.getTextParagraphs()) {
                    var value = new StringBuilder();
                    for (var run : p.getTextRuns()) {
                        value.append(run.getRawText());
                        if (run.getHyperlink() != null) value.append(" ").append(run.getHyperlink().getAddress());
                    }
                    emit(p.getBulletStyle() != null ? "list_item" : "text", path, value.toString());
                }
            } else if (item instanceof GroupShape<?, ?> group) {
                shapes(group.getShapes(), path);
            }
        }
    }

    /** Открывает только переданный файл. Формулы не вычисляются, внешние объекты не открываются. */
    public static void main(String[] args) throws Exception {
        System.setOut(System.err);
        if (args.length == 0) return;
        // Завершает JVM, если родительский парсер аварийно остановлен во время чтения.
        ProcessHandle.current().parent().orElseThrow().onExit()
            .thenRun(() -> Runtime.getRuntime().halt(1));
        try (InputStream in = Files.newInputStream(Path.of(args[1]))) {
            switch (args[0]) {
                case "doc" -> { try (var doc = new HWPFDocument(in)) { binaryWord(doc); } }
                case "docx" -> { try (var doc = new XWPFDocument(in)) { word(doc); } }
                case "xls" -> { try (var book = new HSSFWorkbook(in)) { sheets(book); } }
                case "xlsx" -> { try (var book = new XSSFWorkbook(in)) { sheets(book); } }
                case "ppt", "pptx" -> {
                    try (SlideShow<?, ?> slides = args[0].equals("ppt")
                            ? new HSLFSlideShow(in) : new XMLSlideShow(in)) {
                        for (var slide : slides.getSlides()) shapes(slide.getShapes(), "slide/" + slide.getSlideNumber());
                    }
                }
                default -> throw new IllegalArgumentException("unknown format");
            }
        }
    }
}
