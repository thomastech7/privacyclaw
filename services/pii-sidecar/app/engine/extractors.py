import csv
import io
from dataclasses import dataclass
from pathlib import Path
import docx
import openpyxl
import pypdf
import xlrd
from odf import opendocument, table as odf_table, teletype as odf_teletype

MAX_SHEET_ROWS = 500
MAX_SHEET_COLS = 40
MAX_ODS_REPEAT = 64
MIN_PDF_PAGE_TEXT_CHARS = 10


@dataclass
class ExtractedDocument:
    format: str
    markdown: str
    stats: dict[str, int | bool]


def _escape_md_cell(value: object) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    return text.replace("|", "\\|").strip()


def _rows_to_markdown_table(rows: list[list[str]]) -> str:
    if not rows:
        return "_(empty)_"
    width = max(len(r) for r in rows)
    normalized = [r + [""] * (width - len(r)) for r in rows]
    header = "| " + " | ".join(_escape_md_cell(cell) for cell in normalized[0]) + " |"
    separator = "| " + " | ".join("---" for _ in range(width)) + " |"
    body = [
        "| " + " | ".join(_escape_md_cell(cell) for cell in row) + " |"
        for row in normalized[1:]
    ]
    return "\n".join([header, separator, *body])


def _truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return (
        text[:max_chars] + "\n\n[Document content truncated to configured character budget]",
        True,
    )


def _extract_pdf(data: bytes) -> ExtractedDocument:
    reader = pypdf.PdfReader(io.BytesIO(data))
    parts: list[str] = []
    low_text_pages = 0
    for idx, page in enumerate(reader.pages, start=1):
        page_text = (page.extract_text() or "").strip()
        if len(page_text) < MIN_PDF_PAGE_TEXT_CHARS:
            low_text_pages += 1
            parts.append(
                f"### Page {idx}\n"
                f"[Page {idx} contains little or no extractable text; raw page image withheld for PII safety]"
                + (f"\n{page_text}" if page_text else "")
            )
        else:
            parts.append(f"### Page {idx}\n{page_text}")
    return ExtractedDocument(
        format="pdf",
        markdown="\n\n".join(parts) if parts else "_(empty PDF)_",
        stats={"pages": len(reader.pages), "low_text_pages": low_text_pages},
    )


def _extract_docx(data: bytes) -> ExtractedDocument:
    document = docx.Document(io.BytesIO(data))
    parts: list[str] = []
    paragraph_count = 0
    table_count = 0

    for section in document.sections:
        for hf in (section.header, section.footer):
            if hf is not None:
                hf_lines = [p.text.strip() for p in hf.paragraphs if p.text and p.text.strip()]
                if hf_lines:
                    parts.append("\n".join(hf_lines))

    for p in document.paragraphs:
        if p.text and p.text.strip():
            parts.append(p.text.strip())
            paragraph_count += 1

    for tbl in document.tables:
        table_count += 1
        rows: list[list[str]] = []
        for row in tbl.rows[:MAX_SHEET_ROWS]:
            rows.append([cell.text for cell in row.cells[:MAX_SHEET_COLS]])
        parts.append(f"#### Table {table_count}\n{_rows_to_markdown_table(rows)}")

    return ExtractedDocument(
        format="docx",
        markdown="\n\n".join(parts) if parts else "_(empty DOCX)_",
        stats={"paragraphs": paragraph_count, "tables": table_count},
    )


def _extract_xlsx(data: bytes) -> ExtractedDocument:
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True, read_only=True)
    parts: list[str] = []
    total_rows = 0
    truncated_rows = False
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows: list[list[str]] = []
            for row_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if row_idx >= MAX_SHEET_ROWS:
                    truncated_rows = True
                    break
                cells = [
                    "" if val is None else str(val)
                    for val in list(row)[:MAX_SHEET_COLS]
                ]
                if any(c.strip() for c in cells):
                    rows.append(cells)
            total_rows += len(rows)
            parts.append(f"### Sheet: {sheet_name}\n{_rows_to_markdown_table(rows)}")
    finally:
        wb.close()

    return ExtractedDocument(
        format="xlsx",
        markdown="\n\n".join(parts) if parts else "_(empty workbook)_",
        stats={
            "sheets": len(parts),
            "rows": total_rows,
            "rows_truncated": truncated_rows,
        },
    )


def _extract_xls(data: bytes) -> ExtractedDocument:
    wb = xlrd.open_workbook(file_contents=data)
    parts: list[str] = []
    total_rows = 0
    truncated_rows = False
    for sheet in wb.sheets():
        rows: list[list[str]] = []
        row_limit = min(sheet.nrows, MAX_SHEET_ROWS)
        if sheet.nrows > MAX_SHEET_ROWS:
            truncated_rows = True
        col_limit = min(sheet.ncols, MAX_SHEET_COLS)
        for r in range(row_limit):
            cells = [str(sheet.cell_value(r, c)) for c in range(col_limit)]
            if any(cell.strip() for cell in cells):
                rows.append(cells)
        total_rows += len(rows)
        parts.append(f"### Sheet: {sheet.name}\n{_rows_to_markdown_table(rows)}")
    return ExtractedDocument(
        format="xls",
        markdown="\n\n".join(parts) if parts else "_(empty XLS workbook)_",
        stats={
            "sheets": wb.nsheets,
            "rows": total_rows,
            "rows_truncated": truncated_rows,
        },
    )


def _extract_ods(data: bytes) -> ExtractedDocument:
    doc = opendocument.load(io.BytesIO(data))
    parts: list[str] = []
    total_rows = 0
    truncated_rows = False
    sheets = doc.spreadsheet.getElementsByType(odf_table.Table)
    for sheet in sheets:
        name = sheet.getAttribute("name") or "Sheet"
        rows: list[list[str]] = []
        for row_el in sheet.getElementsByType(odf_table.TableRow):
            if len(rows) >= MAX_SHEET_ROWS:
                truncated_rows = True
                break
            cells: list[str] = []
            for cell_el in row_el.getElementsByType(odf_table.TableCell):
                if len(cells) >= MAX_SHEET_COLS:
                    break
                repeat_raw = cell_el.getAttribute("numbercolumnsrepeated")
                repeat = min(int(repeat_raw), MAX_ODS_REPEAT) if repeat_raw else 1
                text = odf_teletype.extractText(cell_el)
                for _ in range(repeat):
                    if len(cells) >= MAX_SHEET_COLS:
                        break
                    cells.append(text)
            if any(c.strip() for c in cells):
                rows.append(cells)
        total_rows += len(rows)
        parts.append(f"### Sheet: {name}\n{_rows_to_markdown_table(rows)}")
    return ExtractedDocument(
        format="ods",
        markdown="\n\n".join(parts) if parts else "_(empty ODS spreadsheet)_",
        stats={
            "sheets": len(sheets),
            "rows": total_rows,
            "rows_truncated": truncated_rows,
        },
    )


def _extract_delimited(data: bytes, delimiter: str, fmt: str) -> ExtractedDocument:
    text = data.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows: list[list[str]] = []
    truncated = False
    for idx, row in enumerate(reader):
        if idx >= MAX_SHEET_ROWS:
            truncated = True
            break
        cells = row[:MAX_SHEET_COLS]
        if any(c.strip() for c in cells):
            rows.append(cells)
    return ExtractedDocument(
        format=fmt,
        markdown=_rows_to_markdown_table(rows),
        stats={"rows": len(rows), "rows_truncated": truncated},
    )


def extract_document_text(
    filename: str,
    content_type: str | None,
    data: bytes,
    max_chars: int = 120_000,
) -> ExtractedDocument:
    ext = Path(filename).suffix.lower()
    mime = (content_type or "").split(";")[0].strip().lower()

    if ext == ".pdf" or mime == "application/pdf":
        doc = _extract_pdf(data)
    elif (
        ext == ".docx"
        or mime == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ):
        doc = _extract_docx(data)
    elif ext in {".xlsx", ".xlsm"} or mime in {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.ms-excel.sheet.macroenabled.12",
    }:
        doc = _extract_xlsx(data)
    elif ext == ".xls" or mime == "application/vnd.ms-excel":
        doc = _extract_xls(data)
    elif ext == ".ods" or mime == "application/vnd.oasis.opendocument.spreadsheet":
        doc = _extract_ods(data)
    elif ext == ".tsv" or mime == "text/tab-separated-values":
        doc = _extract_delimited(data, "\t", "tsv")
    elif ext == ".csv" or mime == "text/csv":
        doc = _extract_delimited(data, ",", "csv")
    else:
        doc = ExtractedDocument(
            format=ext.lstrip(".") or "text",
            markdown=data.decode("utf-8", errors="replace"),
            stats={"bytes": len(data)},
        )

    truncated_md, text_truncated = _truncate_text(doc.markdown, max_chars)
    doc.markdown = truncated_md
    doc.stats["text_truncated"] = text_truncated
    return doc
