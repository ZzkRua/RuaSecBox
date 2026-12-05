"""Local file and directory scanner built on in-memory parsers and detector."""

import os
from datetime import datetime
from pathlib import Path
from typing import Iterable

from bs4 import BeautifulSoup

from ruasecbox.core.models import ALL_FINDING_TYPES, FindingType, ScanResult, SourceReport
from ruasecbox.modules.leak.detector import detect_chunks
from ruasecbox.modules.leak.parsers import (
    SUPPORTED_EXTENSIONS,
    detect_format,
    parse_bytes,
    parse_html_soup,
)

SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "node_modules"})


def scan_bytes(
    data: bytes,
    *,
    source: str,
    filename: str = "",
    content_type: str = "",
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
    referrer: str = "",
    note: str = "",
    url: str = "",
    status_code: int = 0,
    content_length: int | None = None,
    path_chain: tuple[str, ...] = (),
) -> SourceReport:
    """Parse raw bytes in memory and run context-aware sensitive-info detection."""
    detected_fmt = (
        detect_format(data, filename=filename or source, content_type=content_type)
        or "unknown"
    )
    resolved_length = len(data) if content_length is None else content_length
    try:
        fmt, chunks = parse_bytes(
            data,
            filename=filename or source,
            content_type=content_type,
        )
        findings = detect_chunks(
            chunks,
            source=source,
            strict_bank_context=strict_bank_context,
            enabled_types=enabled_types,
        )
        is_empty_pdf = fmt == "pdf" and len(chunks) == 0
        resolved_note = (
            (note or "未提取到文字，疑似图片/盖章扫描件 PDF") if is_empty_pdf else note
        )
        return SourceReport(
            source=source,
            source_type=fmt,
            findings=tuple(findings),
            empty_text=is_empty_pdf,
            manual_review_reason="empty_pdf" if is_empty_pdf else "",
            referrer=referrer,
            note=resolved_note,
            url=url,
            status_code=status_code,
            content_length=resolved_length,
            path_chain=path_chain,
        )
    except Exception as exc:  # noqa: BLE001 - capture parser errors per source
        return SourceReport(
            source=source,
            source_type=detected_fmt,
            error=str(exc),
            referrer=referrer,
            note=note,
            url=url,
            status_code=status_code,
            content_length=resolved_length,
        )


def scan_html_soup(
    soup: BeautifulSoup,
    *,
    source: str,
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
    status_code: int = 0,
    content_length: int = 0,
    referrer: str = "",
    note: str = "",
    url: str = "",
    path_chain: tuple[str, ...] = (),
) -> SourceReport:
    """Detect sensitive info directly from an already-parsed ``BeautifulSoup`` tree."""
    try:
        chunks = parse_html_soup(soup)
        findings = detect_chunks(
            chunks,
            source=source,
            strict_bank_context=strict_bank_context,
            enabled_types=enabled_types,
        )
        return SourceReport(
            source=source,
            source_type="html",
            findings=tuple(findings),
            referrer=referrer,
            note=note,
            url=url,
            status_code=status_code,
            content_length=content_length,
            path_chain=path_chain,
        )
    except Exception as exc:  # noqa: BLE001 - capture parser errors per source
        return SourceReport(
            source=source,
            source_type="html",
            error=str(exc),
            referrer=referrer,
            note=note,
            url=url,
            status_code=status_code,
            content_length=content_length,
        )


def _scan_single_file(
    file_path: Path,
    *,
    max_bytes: int,
    max_file_size_mb: float,
    strict_bank_context: bool,
    enabled_types: Iterable[FindingType] | None = None,
) -> SourceReport:
    ext = file_path.suffix.lower()
    fallback_type = ext.lstrip(".") or "unknown"
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        return SourceReport(
            source=str(file_path),
            source_type=fallback_type,
            error=f"无法读取文件信息: {exc}",
        )

    if size > max_bytes:
        return SourceReport(
            source=str(file_path),
            source_type=fallback_type,
            error=f"文件体积超过上限 ({max_file_size_mb:g} MB)",
        )

    try:
        data = file_path.read_bytes()
    except OSError as exc:
        return SourceReport(
            source=str(file_path),
            source_type=fallback_type,
            error=f"读取文件失败: {exc}",
        )

    return scan_bytes(
        data,
        source=str(file_path),
        filename=file_path.name,
        strict_bank_context=strict_bank_context,
        enabled_types=enabled_types,
    )


def _should_scan_directory_file(file_path: Path, *, max_bytes: int) -> bool:
    if file_path.suffix.lower() in SUPPORTED_EXTENSIONS:
        return True
    try:
        if file_path.stat().st_size > max_bytes:
            return False
        with file_path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return False
    if head.startswith((b"%PDF-", b"PK\x03\x04")):
        try:
            return detect_format(file_path.read_bytes(), filename=file_path.name) is not None
        except OSError:
            return False
    return False


def scan_local_path(
    target: str | Path,
    *,
    max_file_size_mb: float = 10.0,
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
) -> ScanResult:
    """Scan a local file or directory tree for sensitive information leaks."""
    path = Path(target)
    max_bytes = max(1, int(max_file_size_mb * 1024 * 1024))
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    resolved_types = tuple(enabled_types) if enabled_types is not None else ALL_FINDING_TYPES

    if not path.exists():
        return ScanResult(
            reports=(
                SourceReport(
                    source=str(path),
                    source_type="unknown",
                    error="路径不存在",
                ),
            ),
            scanned_at=scanned_at,
            enabled_types=resolved_types,
        )

    if path.is_file():
        return ScanResult(
            reports=(
                _scan_single_file(
                    path,
                    max_bytes=max_bytes,
                    max_file_size_mb=max_file_size_mb,
                    strict_bank_context=strict_bank_context,
                    enabled_types=enabled_types,
                ),
            ),
            scanned_at=scanned_at,
            enabled_types=resolved_types,
        )

    reports: list[SourceReport] = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            file_path = Path(root) / name
            if not _should_scan_directory_file(file_path, max_bytes=max_bytes):
                continue
            reports.append(
                _scan_single_file(
                    file_path,
                    max_bytes=max_bytes,
                    max_file_size_mb=max_file_size_mb,
                    strict_bank_context=strict_bank_context,
                    enabled_types=enabled_types,
                )
            )

    return ScanResult(
        reports=tuple(reports),
        scanned_at=scanned_at,
        enabled_types=resolved_types,
    )
