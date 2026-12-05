"""In-memory multi-format document parsers with magic-byte format detection."""

import csv
import io
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from docx import Document
from openpyxl import load_workbook
from pypdf import PdfReader

from ruasecbox.modules.leak.detector import TextChunk

try:
    import lxml  # noqa: F401

    HTML_PARSER = "lxml"
except ImportError:
    HTML_PARSER = "html.parser"

SUPPORTED_EXTENSIONS = frozenset(
    {".txt", ".csv", ".html", ".htm", ".xlsx", ".docx", ".pdf"}
)

_EXT_TO_FORMAT = {
    ".txt": "txt",
    ".csv": "csv",
    ".html": "html",
    ".htm": "html",
    ".xlsx": "xlsx",
    ".docx": "docx",
    ".pdf": "pdf",
}

_CONTENT_TYPE_TO_FORMAT = {
    "text/html": "html",
    "application/xhtml+xml": "html",
    "text/csv": "csv",
    "application/csv": "csv",
    "text/plain": "txt",
    "application/pdf": "pdf",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
}


def _decode_text(data: bytes) -> str:
    """Decode bytes using UTF-8-SIG, GB18030, or replacement UTF-8."""
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _format_cell_value(value: Any) -> str:
    """Convert spreadsheet cell value to string without float '.0' noise."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return f"{value:.0f}"
        return str(value)
    return str(value).strip()


def _looks_like_header_row(cells: list[str]) -> bool:
    """Return True if at least one cell contains non-numeric label text."""
    joined = "".join(cells).strip()
    return bool(joined) and any(not ch.isdigit() and ch not in "*＊- " for ch in joined)


def detect_format(
    data: bytes,
    *,
    filename: str = "",
    content_type: str = "",
) -> str | None:
    """Detect supported document format using magic bytes, filename, or MIME type."""
    if data.startswith(b"%PDF-"):
        return "pdf"

    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
        except zipfile.BadZipFile:
            return None
        if any(name.startswith("xl/") for name in names):
            return "xlsx"
        if any(name.startswith("word/") for name in names):
            return "docx"
        return None

    if filename:
        path_part = urlparse(filename).path or filename
        ext = Path(path_part).suffix.lower()
        if ext in _EXT_TO_FORMAT:
            return _EXT_TO_FORMAT[ext]

    if content_type:
        mime = content_type.split(";", 1)[0].strip().lower()
        if mime in _CONTENT_TYPE_TO_FORMAT:
            return _CONTENT_TYPE_TO_FORMAT[mime]

    head = data[:256].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html")):
        return "html"

    return None


def parse_txt_bytes(data: bytes) -> list[TextChunk]:
    """Parse plain text bytes into line-indexed chunks."""
    text = _decode_text(data)
    chunks: list[TextChunk] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        cleaned = line.strip()
        if cleaned:
            chunks.append(TextChunk(text=cleaned, location=f"第 {idx} 行"))
    return chunks


def parse_csv_bytes(data: bytes) -> list[TextChunk]:
    """Parse CSV bytes using the header row as context hint."""
    text = _decode_text(data)
    reader = csv.reader(io.StringIO(text))
    chunks: list[TextChunk] = []
    header_hint = ""

    for idx, row in enumerate(reader, start=1):
        cells = [cell.strip() for cell in row]
        non_empty = [c for c in cells if c]
        if not non_empty:
            continue
        if not header_hint and _looks_like_header_row(non_empty):
            header_hint = " | ".join(non_empty)
        chunks.append(
            TextChunk(
                text=" | ".join(non_empty),
                location=f"第 {idx} 行",
                context_hint=header_hint,
            )
        )
    return chunks


def parse_html_soup(soup: BeautifulSoup) -> list[TextChunk]:
    """Parse an existing BeautifulSoup tree without double-counting tables."""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    chunks: list[TextChunk] = []
    tables = list(soup.find_all("table"))
    for t_idx, table in enumerate(tables, start=1):
        header_hint = ""
        for r_idx, row in enumerate(table.find_all("tr"), start=1):
            cells = [
                " ".join(cell.get_text(" ", strip=True).split())
                for cell in row.find_all(["th", "td"])
            ]
            non_empty = [c for c in cells if c]
            if not non_empty:
                continue
            if r_idx == 1 and _looks_like_header_row(non_empty):
                header_hint = " | ".join(non_empty)
            chunks.append(
                TextChunk(
                    text=" | ".join(non_empty),
                    location=f"网页表格 {t_idx}:第 {r_idx} 行",
                    context_hint=header_hint,
                )
            )
        table.decompose()

    body_text = soup.get_text("\n", strip=True)
    for idx, line in enumerate(body_text.splitlines(), start=1):
        cleaned = " ".join(line.split())
        if cleaned:
            chunks.append(TextChunk(text=cleaned, location=f"网页正文:第 {idx} 行"))
    return chunks


def parse_html_bytes(data: bytes) -> list[TextChunk]:
    """Parse HTML tables and remaining body text without double-counting tables."""
    text = _decode_text(data)
    soup = BeautifulSoup(text, HTML_PARSER)
    return parse_html_soup(soup)


def parse_xlsx_bytes(data: bytes) -> list[TextChunk]:
    """Parse an Excel (.xlsx) workbook strictly in memory."""
    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    chunks: list[TextChunk] = []
    try:
        for sheet in wb.worksheets:
            header_hint = ""
            for row_idx, row in enumerate(sheet.iter_rows(values_only=True), start=1):
                cells = [_format_cell_value(cell) for cell in row]
                non_empty = [c for c in cells if c]
                if not non_empty:
                    continue
                if not header_hint and _looks_like_header_row(non_empty):
                    header_hint = " | ".join(non_empty)
                chunks.append(
                    TextChunk(
                        text=" | ".join(non_empty),
                        location=f"{sheet.title}:第 {row_idx} 行",
                        context_hint=header_hint,
                    )
                )
    finally:
        wb.close()
    return chunks


def parse_docx_bytes(data: bytes) -> list[TextChunk]:
    """Parse a Word (.docx) document's paragraphs and tables in memory."""
    document = Document(io.BytesIO(data))
    chunks: list[TextChunk] = []

    for idx, para in enumerate(document.paragraphs, start=1):
        cleaned = " ".join(para.text.split())
        if cleaned:
            chunks.append(TextChunk(text=cleaned, location=f"段落 {idx}"))

    for t_idx, table in enumerate(document.tables, start=1):
        header_hint = ""
        for r_idx, row in enumerate(table.rows, start=1):
            cells = [" ".join(cell.text.split()) for cell in row.cells]
            non_empty = [c for c in cells if c]
            if not non_empty:
                continue
            if r_idx == 1 and _looks_like_header_row(non_empty):
                header_hint = " | ".join(non_empty)
            chunks.append(
                TextChunk(
                    text=" | ".join(non_empty),
                    location=f"表格 {t_idx}:第 {r_idx} 行",
                    context_hint=header_hint,
                )
            )
    return chunks


def parse_pdf_bytes(data: bytes) -> list[TextChunk]:
    """Parse text-based PDF pages in memory."""
    reader = PdfReader(io.BytesIO(data))
    chunks: list[TextChunk] = []
    for page_idx, page in enumerate(reader.pages, start=1):
        extracted = (page.extract_text() or "").strip()
        if extracted:
            chunks.append(TextChunk(text=extracted, location=f"第 {page_idx} 页"))
    return chunks


_FORMAT_PARSERS = {
    "txt": parse_txt_bytes,
    "csv": parse_csv_bytes,
    "html": parse_html_bytes,
    "xlsx": parse_xlsx_bytes,
    "docx": parse_docx_bytes,
    "pdf": parse_pdf_bytes,
}


def parse_bytes(
    data: bytes,
    *,
    filename: str = "",
    content_type: str = "",
) -> tuple[str, list[TextChunk]]:
    """Detect format and parse raw bytes into ``(format_name, chunks)``."""
    fmt = detect_format(data, filename=filename, content_type=content_type)
    if fmt is None or fmt not in _FORMAT_PARSERS:
        raise ValueError(f"不支持的文件格式: {filename or content_type or 'unknown'}")
    return fmt, _FORMAT_PARSERS[fmt](data)
