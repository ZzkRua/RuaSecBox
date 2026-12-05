"""Authorized web page and extensionless attachment scanner with priority discovery."""

import hashlib
import heapq
import ipaddress
import re
import threading
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from ruasecbox.core.http_client import (
    FetchResponse,
    SafeHttpClient,
    ScopeViolationError,
    SizeLimitExceededError,
    UnsupportedContentTypeError,
    normalize_host,
    wait_if_paused,
)
from ruasecbox.core.models import (
    ALL_FINDING_TYPES,
    FindingType,
    ScanResult,
    SourceReport,
)
from ruasecbox.modules.leak.parsers import HTML_PARSER, _decode_text, detect_format
from ruasecbox.modules.leak.scanner import scan_bytes, scan_html_soup

_ATTACHMENT_EXTENSIONS = frozenset({".xlsx", ".docx", ".pdf", ".csv", ".txt"})
_LEGACY_OFFICE_EXTENSIONS = frozenset(
    {".doc", ".xls", ".ppt", ".pptx", ".wps", ".et", ".dps"}
)
_ARCHIVE_EXTENSIONS = frozenset({".zip", ".rar", ".7z"})
_LEGACY_OFFICE_MIMES = frozenset(
    {
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/wps-office.doc",
        "application/wps-office.xls",
    }
)
_ARCHIVE_MIMES = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/x-rar-compressed",
        "application/vnd.rar",
        "application/x-7z-compressed",
    }
)
_STATIC_IGNORE_EXTENSIONS = frozenset(
    {
        ".css",
        ".js",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".wmv",
        ".flv",
        ".swf",
        ".webm",
        ".m3u8",
        ".ts",
        ".mkv",
        ".ogg",
        ".m4a",
        ".exe",
        ".msi",
        ".apk",
    }
)
_ATTACHMENT_URL_HINTS = (
    "download",
    "attach",
    "fujian",
    "getfile",
    "wbfile",
    "downfile",
    "filedown",
    "/__local/",
)
_ATTACHMENT_TEXT_HINTS = (
    ".xlsx",
    ".docx",
    ".pdf",
    ".csv",
    ".txt",
    "附件",
    "下载",
)
_SUPPORTED_DOC_FORMATS = frozenset({"xlsx", "docx", "pdf", "csv", "txt"})

_TIER1_KEYWORDS = (
    "公示",
    "名单",
    "拟录取",
    "拟聘",
    "奖学金",
    "助学金",
    "资助",
    "困难认定",
    "励志",
    "报销",
    "补贴",
    "体检",
    "推免",
    "保研",
    "助学贷款",
    "建档立卡",
    "家庭经济困难",
    "勤工助学",
    "党员",
    "就业",
)
_HIGH_VALUE_ATTACHMENT_KEYWORDS = _TIER1_KEYWORDS + (
    "汇总表",
    "初审",
    "花名册",
    "明细表",
    "录取",
    "受助",
)
_TIER2_KEYWORDS = (
    "通知",
    "公告",
    "通告",
    "附件",
    "下载",
    "学生工作",
    "学工",
    "教务",
    "招生",
    "财务",
    "人事",
    "研究生",
    "信息公开",
    "成绩",
    "绩点",
    "排名",
    "补考",
    "重修",
    "学籍",
    "学费",
    "缴费",
    "报到证",
    "复试",
    "调剂",
    "政审",
    "新生",
)
_DEPT_SUBDOMAINS = (
    "xgc.",
    "jwc.",
    "cwc.",
    "rsc.",
    "zjc.",
    "zs.",
    "zsb.",
    "yz.",
    "yjs.",
    "gs.",
    "xgb.",
    "zz.",
    "zizhu.",
    "xxgk.",
    "gongkai.",
    "xsc.",
    "jw.",
    "oa.",
    "portal.",
    "ehall.",
    "zzb.",
    "yjsy.",
)
_LOW_VALUE_KEYWORDS = (
    "english",
    "login",
    "logout",
    "sso",
    "video",
    "photo",
    "gallery",
    "视频",
    "图集",
    "校园风光",
    "学校简介",
    "历史沿革",
    "新闻",
    "要闻",
    "动态",
    "讲座",
    "会议",
    "学术",
    "竞赛",
    "团学",
    "文体",
    "志愿",
    "校友",
    "捐赠",
    "校庆",
)

_RAW_DOC_URL_RE = re.compile(
    r"""(?:https?://[^\s"'<>]+|/[A-Za-z0-9_./%-]+)\.(?:pdf|xlsx|docx|csv)(?:\?[^\s"'<>]*)?""",
    re.IGNORECASE,
)
_RAW_LOCAL_URL_RE = re.compile(
    r"""/__local/[A-Za-z0-9_./%-]+(?:\.(?:pdf|xlsx|docx|csv|txt))?""",
    re.IGNORECASE,
)
_PINYIN_TIER1_RE = re.compile(
    r"(?:^|[/._-])(?:gongshi|zizhu|jxj|zxj|mingdan)(?:$|[/._-])",
    re.IGNORECASE,
)
_PINYIN_TIER2_RE = re.compile(
    r"(?:^|[/._-])(?:tzgg|gsgg|xwgg|xxgk|xsgz|zsjy|jwc|xgc|cwc|rsc|yjs|zjc)(?:$|[/._-])",
    re.IGNORECASE,
)
_PAGINATION_QUERY_RE = re.compile(
    r"([?&](?:page|pagenum|pn|p|pageNo|currentPage)=)\d+",
    re.IGNORECASE,
)
_PAGINATION_PATH_RE = re.compile(
    r"([/_])\d+(\.(?:html?|shtml|aspx?|jsp))$",
    re.IGNORECASE,
)
_PAGINATION_STEM_RE = re.compile(r"^(?:list|index|page)[_-]?\d+$", re.IGNORECASE)
_PAGINATION_STEM_PATH_RE = re.compile(
    r"(/(?:list|index|page)[_-]?)\d+(\.(?:html?|shtml|aspx?|jsp))$",
    re.IGNORECASE,
)
_PAGINATION_STRIP_RE = re.compile(r"[\s<>«»‹›\[\]()【】]+")
_PAGINATION_LABELS = frozenset(
    {
        "下一页",
        "下页",
        "上一页",
        "上页",
        "末页",
        "首页",
        "尾页",
        "第一页",
        "最后一页",
        "next",
        "prev",
        "more",
    }
)
_CAPTCHA_HTML_RE = re.compile(
    r"(验证码|校验码|图形码|请输入验证|captcha|verifycode|vcode|checkcode|geetest|recaptcha)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ScanProgress:
    """Real-time progress snapshot emitted during web scanning."""

    completed: int
    total: int
    current_url: str
    stage: str


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_target_input(raw: str) -> list[str]:
    """Expand a bare domain or URL string into candidate HTTP(S) entry URLs."""
    cleaned = raw.strip()
    if not cleaned:
        return []
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://")):
        return [urldefrag(cleaned).url]
    if "://" in cleaned or lowered.startswith(("javascript:", "mailto:", "tel:", "file:")):
        return []

    parsed = urlparse(f"http://{cleaned}")
    host = (parsed.hostname or "").lower()
    if not host:
        return []

    try:
        port = parsed.port
    except ValueError:
        return []

    if host == "localhost" or _is_ip_literal(host) or (port is not None and port != 443):
        return [urldefrag(f"http://{cleaned}").url]
    if port == 443:
        return [urldefrag(f"https://{cleaned}").url]
    if host.startswith("www."):
        return [
            urldefrag(f"https://{cleaned}").url,
            urldefrag(f"http://{cleaned}").url,
        ]
    return [
        urldefrag(f"https://www.{cleaned}").url,
        urldefrag(f"https://{cleaned}").url,
        urldefrag(f"http://www.{cleaned}").url,
        urldefrag(f"http://{cleaned}").url,
    ]


def derive_allowed_hosts(
    targets: Sequence[str],
    *,
    allow_subdomains: bool = False,
) -> list[str]:
    """Derive host allowlist entries from normalized URLs or bare domains."""
    hosts: list[str] = []
    seen: set[str] = set()
    for target in targets:
        host = normalize_host(target)
        if not host:
            continue
        if (
            allow_subdomains
            and host.startswith("www.")
            and not _is_ip_literal(host)
            and len(host.split(".")) >= 3
        ):
            host = host[4:]
        if host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def score_page_url(url: str, link_text: str = "") -> int:
    """Score a discovered URL by likelihood of containing public notice/PII data."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    combined = f"{parsed.path} {parsed.query} {link_text}".lower()

    score = 0
    if any(kw in combined for kw in _TIER1_KEYWORDS):
        score += 30
    elif _PINYIN_TIER1_RE.search(parsed.path):
        score += 25
    if any(kw in combined for kw in _TIER2_KEYWORDS):
        score += 18
    elif _PINYIN_TIER2_RE.search(parsed.path):
        score += 15
    if any(host.startswith(prefix) for prefix in _DEPT_SUBDOMAINS):
        score += 15
    if any(kw in combined for kw in _LOW_VALUE_KEYWORDS):
        score -= 10
    return score


def _clean_pagination_label(link_text: str) -> str:
    return _PAGINATION_STRIP_RE.sub("", link_text).lower()


def _pagination_key(url: str, link_text: str = "") -> str | None:
    parsed = urlparse(url)
    new_query = _PAGINATION_QUERY_RE.sub(r"\1{n}", parsed.query)
    if new_query != parsed.query:
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

    cleaned_text = _clean_pagination_label(link_text)
    stem = Path(parsed.path).stem
    is_pag_label = cleaned_text in _PAGINATION_LABELS or (
        cleaned_text.isdigit() and 1 <= int(cleaned_text) <= 999
    )
    if _PAGINATION_STEM_RE.match(stem) or is_pag_label:
        new_path = _PAGINATION_STEM_PATH_RE.sub(r"\1{n}\2", parsed.path)
        if new_path != parsed.path:
            return f"{parsed.scheme}://{parsed.netloc}{new_path}?{parsed.query}"
        new_path = _PAGINATION_PATH_RE.sub(r"\1{n}\2", parsed.path)
        if new_path != parsed.path:
            return f"{parsed.scheme}://{parsed.netloc}{new_path}?{parsed.query}"
        return f"{parsed.scheme}://{parsed.netloc}{Path(parsed.path).parent}"
    return None


def _report_source_label(url: str, filename: str) -> str:
    if not filename:
        return url
    path_tail = Path(urlparse(url).path).name
    if filename != path_tail:
        return f"{url} [{filename}]"
    return url


def _is_valid_http_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def _is_high_value_attachment(
    url: str,
    link_text: str,
    page_title: str,
    att_score: int,
) -> bool:
    if att_score >= 15:
        return True
    combined = f"{url} {link_text} {page_title}".lower()
    return any(kw in combined for kw in _HIGH_VALUE_ATTACHMENT_KEYWORDS)


def _looks_like_captcha_html(html_bytes: bytes) -> bool:
    if not html_bytes:
        return False
    text = _decode_text(html_bytes[:32768])
    return _CAPTCHA_HTML_RE.search(text) is not None


def _extract_page_resources_from_soup(
    soup: BeautifulSoup,
    raw_text: str,
    base_url: str,
) -> tuple[
    list[tuple[int, str, str]],
    list[tuple[int, str, str]],
    list[tuple[str, int, str, str]],
    str,
]:
    """Extract ``(attachments, pages, manual_links, page_title)`` from parsed soup."""
    page_title = soup.title.get_text(" ", strip=True) if soup.title else ""
    att_entries: dict[str, tuple[int, str]] = {}
    page_entries: dict[str, tuple[int, str]] = {}
    manual_entries: dict[str, tuple[str, int, str]] = {}

    def record_manual_or_ignore(resolved: str, suffix: str, link_text: str) -> bool:
        if suffix in _LEGACY_OFFICE_EXTENSIONS:
            reason = "legacy_office"
        elif suffix in _ARCHIVE_EXTENSIONS:
            reason = "archive"
        else:
            return suffix in _STATIC_IGNORE_EXTENSIONS

        score = score_page_url(resolved, link_text)
        prev = manual_entries.get(resolved)
        if prev is None or score > prev[1]:
            manual_entries[resolved] = (reason, score, link_text)
        return True

    def add_attachment(raw_url: str, link_text: str = "") -> None:
        resolved = urldefrag(urljoin(base_url, raw_url)).url
        if not _is_valid_http_url(resolved):
            return
        suffix = Path(urlparse(resolved).path).suffix.lower()
        if record_manual_or_ignore(resolved, suffix, link_text):
            return
        score = score_page_url(resolved, link_text)
        prev = att_entries.get(resolved)
        if prev is None:
            att_entries[resolved] = (score, link_text)
        else:
            best_score = max(prev[0], score)
            best_text = prev[1] or link_text
            if score > prev[0] and link_text:
                best_text = link_text
            att_entries[resolved] = (best_score, best_text)

    def add_page(raw_url: str, link_text: str = "") -> None:
        resolved = urldefrag(urljoin(base_url, raw_url)).url
        if not _is_valid_http_url(resolved):
            return
        suffix = Path(urlparse(resolved).path).suffix.lower()
        if record_manual_or_ignore(resolved, suffix, link_text):
            return
        score = score_page_url(resolved, link_text)
        if resolved not in page_entries or score > page_entries[resolved][0]:
            page_entries[resolved] = (score, link_text)

    for tag in soup.find_all("a", href=True):
        raw_href = str(tag["href"]).strip()
        if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue

        resolved = urldefrag(urljoin(base_url, raw_href)).url
        if not _is_valid_http_url(resolved):
            continue

        parsed = urlparse(resolved)
        suffix = Path(parsed.path).suffix.lower()
        link_text = " ".join(tag.get_text(" ", strip=True).split())
        if record_manual_or_ignore(resolved, suffix, link_text):
            continue

        path_and_query = f"{parsed.path}?{parsed.query}".lower()
        lower_text = link_text.lower()
        is_html_page_ext = suffix in (".html", ".htm", ".shtml")

        is_attachment = (
            suffix in _ATTACHMENT_EXTENSIONS
            or (
                any(hint in path_and_query for hint in _ATTACHMENT_URL_HINTS)
                and not is_html_page_ext
            )
            or (
                not is_html_page_ext
                and any(hint in lower_text for hint in _ATTACHMENT_TEXT_HINTS)
            )
        )
        if is_attachment:
            add_attachment(resolved, link_text)
        else:
            add_page(resolved, link_text)

    # Extract university department/unit links hidden in <select><option value="..."> dropdowns.
    for option in soup.find_all("option"):
        raw_val = str(option.get("value", "")).strip()
        if not raw_val:
            continue
        lower_val = raw_val.lower()
        if lower_val.startswith(("http://", "https://")) or (
            raw_val.startswith("/") and len(raw_val) > 1
        ):
            opt_text = " ".join(option.get_text(" ", strip=True).split())
            add_page(raw_val, opt_text)

    # Extract embedded PDF/document viewers from iframe / embed / object tags.
    for tag_name, attr in (("iframe", "src"), ("embed", "src"), ("object", "data")):
        for tag in soup.find_all(tag_name):
            raw_src = str(tag.get(attr, "")).strip()
            if not raw_src or raw_src.startswith(("#", "javascript:", "data:")):
                continue
            resolved = urldefrag(urljoin(base_url, raw_src)).url
            parsed = urlparse(resolved)
            suffix = Path(parsed.path).suffix.lower()
            query_files = parse_qs(parsed.query).get("file", [])
            for qfile in query_files:
                add_attachment(qfile, "")
            if (
                suffix in _ATTACHMENT_EXTENSIONS
                or suffix in _LEGACY_OFFICE_EXTENSIONS
                or suffix in _ARCHIVE_EXTENSIONS
                or "/__local/" in parsed.path.lower()
            ):
                add_attachment(resolved, "")

    # Extract CMS hidden attachment paths from raw HTML / inline scripts.
    for pattern in (_RAW_DOC_URL_RE, _RAW_LOCAL_URL_RE):
        for match in pattern.finditer(raw_text):
            candidate = match.group(0).strip()
            add_attachment(candidate, "")

    attachments_sorted = sorted(
        ((score, url, text_val) for url, (score, text_val) in att_entries.items()),
        key=lambda item: -item[0],
    )
    pages_sorted = sorted(
        (
            (score, url, text_val)
            for url, (score, text_val) in page_entries.items()
            if url not in att_entries and url not in manual_entries
        ),
        key=lambda item: -item[0],
    )
    manual_sorted = sorted(
        (
            (reason, score, url, text_val)
            for url, (reason, score, text_val) in manual_entries.items()
        ),
        key=lambda item: (-item[1], item[2]),
    )
    return attachments_sorted, pages_sorted, manual_sorted, page_title


def _extract_scored_links_with_text_from_soup(
    soup: BeautifulSoup,
    raw_text: str,
    base_url: str,
) -> tuple[list[tuple[int, str, str]], list[tuple[int, str, str]], str]:
    """Extract ``(attachments_with_text, pages_with_text, page_title)`` from parsed soup."""
    atts, pages, _, page_title = _extract_page_resources_from_soup(
        soup, raw_text, base_url
    )
    return atts, pages, page_title


def _extract_scored_links_with_text(
    html_bytes: bytes,
    base_url: str,
) -> tuple[list[tuple[int, str]], list[tuple[int, str, str]]]:
    """Extract priority-scored ``(attachments, pages_with_text)`` including CMS paths."""
    raw_text = _decode_text(html_bytes)
    soup = BeautifulSoup(raw_text, HTML_PARSER)
    att_items, page_items, _ = _extract_scored_links_with_text_from_soup(
        soup, raw_text, base_url
    )
    return [(score, url) for score, url, _ in att_items], page_items


def extract_scored_links(
    html_bytes: bytes,
    base_url: str,
) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Extract priority-scored ``(attachments, pages)`` including CMS embedded paths."""
    att_scored, page_items = _extract_scored_links_with_text(html_bytes, base_url)
    return att_scored, [(score, url) for score, url, _ in page_items]


def extract_links(html_bytes: bytes, base_url: str) -> tuple[list[str], list[str]]:
    """Extract deduplicated ``(attachment_urls, page_urls)`` from HTML bytes."""
    att_scored, page_scored = extract_scored_links(html_bytes, base_url)
    return [url for _, url in att_scored], [url for _, url in page_scored]


def load_urls_from_file(path: str | Path) -> list[str]:
    """Load non-empty, non-comment URLs or domains from a UTF-8 text file."""
    content = Path(path).read_text(encoding="utf-8-sig")
    urls: list[str] = []
    for line in content.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        urls.append(cleaned)
    return urls


def _parse_sitemap_xml(xml_bytes: bytes, base_url: str) -> tuple[list[str], list[str]]:
    """Return ``(child_sitemaps, url_locs)`` from sitemap XML bytes."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return [], []

    root_tag = root.tag.rsplit("}", 1)[-1].lower()
    locs: list[str] = []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1].lower() == "loc" and elem.text:
            cleaned = urldefrag(urljoin(base_url, elem.text.strip())).url
            if _is_valid_http_url(cleaned):
                locs.append(cleaned)
    if root_tag == "sitemapindex":
        return locs, []
    return [], locs


def discover_sitemap_urls(
    client: SafeHttpClient,
    origins: Sequence[str],
    *,
    cancel_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    max_urls: int = 150,
) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Politely check robots.txt & sitemap.xml for supplemental URLs."""
    sitemap_queue: list[str] = []
    seen_sitemaps: set[str] = set()
    discovered_locs: list[str] = []
    seen_locs: set[str] = set()

    for origin in origins:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            wait_if_paused(pause_event, cancel_event)
        except InterruptedError:
            break
        robots_url = urljoin(origin, "/robots.txt")
        default_sitemap = urljoin(origin, "/sitemap.xml")
        try:
            resp = client.fetch(
                robots_url, cancel_event=cancel_event, pause_event=pause_event
            )
            if resp.status_code < 400:
                for line in _decode_text(resp.content).splitlines():
                    if line.lower().startswith("sitemap:"):
                        raw_sm = line.split(":", 1)[1].strip()
                        sm_url = urldefrag(urljoin(origin, raw_sm)).url
                        if (
                            sm_url
                            and client.is_url_allowed(sm_url)
                            and sm_url not in seen_sitemaps
                        ):
                            seen_sitemaps.add(sm_url)
                            sitemap_queue.append(sm_url)
        except (
            InterruptedError,
            ScopeViolationError,
            SizeLimitExceededError,
            UnsupportedContentTypeError,
            requests.RequestException,
        ):
            pass

        if default_sitemap not in seen_sitemaps and client.is_url_allowed(default_sitemap):
            seen_sitemaps.add(default_sitemap)
            sitemap_queue.append(default_sitemap)

    child_sitemaps_followed = 0
    idx = 0
    while idx < len(sitemap_queue) and len(discovered_locs) < max_urls:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            wait_if_paused(pause_event, cancel_event)
        except InterruptedError:
            break
        sm_url = sitemap_queue[idx]
        idx += 1
        try:
            sm_resp = client.fetch(
                sm_url, cancel_event=cancel_event, pause_event=pause_event
            )
        except (
            InterruptedError,
            ScopeViolationError,
            SizeLimitExceededError,
            UnsupportedContentTypeError,
            requests.RequestException,
        ):
            continue
        if sm_resp.status_code >= 400:
            continue

        child_maps, url_locs = _parse_sitemap_xml(sm_resp.content, sm_resp.url)
        for child in child_maps:
            if (
                child_sitemaps_followed < 3
                and client.is_url_allowed(child)
                and child not in seen_sitemaps
            ):
                seen_sitemaps.add(child)
                sitemap_queue.append(child)
                child_sitemaps_followed += 1

        for loc in url_locs:
            if len(discovered_locs) >= max_urls:
                break
            if client.is_url_allowed(loc) and loc not in seen_locs:
                seen_locs.add(loc)
                discovered_locs.append(loc)

    att_items: list[tuple[int, str]] = []
    page_items: list[tuple[int, str]] = []
    for loc in discovered_locs:
        suffix = Path(urlparse(loc).path).suffix.lower()
        if suffix in _STATIC_IGNORE_EXTENSIONS:
            continue
        score = score_page_url(loc)
        if suffix in _ATTACHMENT_EXTENSIONS or any(
            hint in loc.lower() for hint in _ATTACHMENT_URL_HINTS
        ):
            att_items.append((score, loc))
        else:
            page_items.append((score, loc))
    return att_items, page_items


def scan_urls(
    seed_urls: Sequence[str],
    *,
    allowed_hosts: Iterable[str] | None = None,
    allow_subdomains: bool = False,
    max_depth: int = 0,
    max_pages: int = 30,
    max_attachments: int = 50,
    rate_limit_qps: float = 1.5,
    max_file_size_mb: float = 10.0,
    timeout: float = 10.0,
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
    use_sitemap: bool = False,
    max_workers: int = 8,
    max_pagination_pages: int = 15,
    host_failure_threshold: int = 3,
    host_5xx_window: int = 20,
    host_5xx_ratio: float = 0.7,
    progress_callback: Callable[[ScanProgress], None] | None = None,
    report_callback: Callable[[SourceReport], None] | None = None,
    cancel_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    client_callback: Callable[[SafeHttpClient], None] | None = None,
) -> ScanResult:
    """Scan authorized domains/URLs and attachments with concurrent priority discovery."""
    raw_inputs = list(dict.fromkeys(u.strip() for u in seed_urls if u.strip()))
    if not raw_inputs:
        return ScanResult()

    expanded_groups: list[list[str]] = []
    all_candidate_urls: list[str] = []
    for raw in raw_inputs:
        candidates = normalize_target_input(raw)
        if candidates:
            expanded_groups.append(candidates)
            all_candidate_urls.extend(candidates)

    if not expanded_groups:
        return ScanResult()

    if allowed_hosts is None:
        effective_hosts = derive_allowed_hosts(
            all_candidate_urls, allow_subdomains=allow_subdomains
        )
    else:
        effective_hosts = [host.strip() for host in allowed_hosts if host.strip()]

    max_bytes = max(1, int(max_file_size_mb * 1024 * 1024))
    pages_unlimited = max_pages <= 0
    atts_unlimited = max_attachments <= 0
    max_queue_buffer = 50000 if pages_unlimited else max(max_pages * 10, 500)
    worker_count = (
        1
        if (not pages_unlimited and max_pages <= 1)
        else max(1, int(max_workers))
    )

    state_cond = threading.Condition()
    reports: list[SourceReport] = []
    # Heap items: (-score, depth, seq, url)
    pq: list[tuple[int, int, int, str]] = []
    seq_counter = 0
    queued_pages: set[str] = set()
    visited_pages: set[str] = set()
    visited_attachments: set[str] = set()
    recorded_manual_urls: set[str] = set()
    seen_att_hashes: dict[str, str] = {}
    parent_map: dict[str, str] = {}
    pagination_counts: dict[str, int] = defaultdict(int)
    completed = 0
    total_planned = 0
    discovered_origins: list[str] = []
    seen_origins: set[str] = set()
    host_conn_failures: dict[str, int] = defaultdict(int)
    host_http_total: dict[str, int] = defaultdict(int)
    host_http_5xx: dict[str, int] = defaultdict(int)
    tripped_hosts: set[str] = set()
    live_hosts: set[str] = set()
    active_workers = 0
    sitemap_checked = False

    resolved_types = tuple(enabled_types) if enabled_types is not None else ALL_FINDING_TYPES

    def _build_scan_result() -> ScanResult:
        return ScanResult(
            reports=tuple(reports),
            scanned_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            enabled_types=resolved_types,
        )

    def record_report(report: SourceReport) -> None:
        with state_cond:
            reports.append(report)
        if report_callback is not None:
            report_callback(report)

    def emit(current_url: str, stage: str) -> None:
        if progress_callback is None:
            return
        with state_cond:
            page_est = (
                len(visited_pages) + len(pq)
                if pages_unlimited
                else min(len(visited_pages) + len(pq), max_pages)
            )
            dynamic_total = page_est + len(visited_attachments)
            snap = ScanProgress(
                completed=completed,
                total=max(dynamic_total, total_planned, completed),
                current_url=current_url,
                stage=stage,
            )
        progress_callback(snap)

    def _endpoint_of(url: str) -> str:
        return (urlparse(url).netloc or "").lower()

    def is_host_tripped(url: str) -> bool:
        ep = _endpoint_of(url)
        if not ep:
            return False
        with state_cond:
            return ep in tripped_hosts

    def record_host_success(url: str) -> None:
        ep = _endpoint_of(url)
        if not ep:
            return
        with state_cond:
            host_conn_failures[ep] = 0
            live_hosts.add(ep)

    def record_host_conn_failure(url: str) -> bool:
        if host_failure_threshold <= 0:
            return False
        ep = _endpoint_of(url)
        if not ep:
            return False
        with state_cond:
            # Never trip an already-proven-alive host due to transient concurrency/WAF drops.
            if ep in live_hosts:
                return False
            host_conn_failures[ep] += 1
            if (
                host_conn_failures[ep] >= host_failure_threshold
                and ep not in tripped_hosts
            ):
                tripped_hosts.add(ep)
                return True
            return False

    def record_host_http_status(url: str, status_code: int) -> bool:
        if host_5xx_window <= 0:
            return False
        ep = _endpoint_of(url)
        if not ep:
            return False
        with state_cond:
            if ep in tripped_hosts or host_http_total[ep] >= host_5xx_window:
                return False
            host_http_total[ep] += 1
            if status_code in (502, 503, 504):
                host_http_5xx[ep] += 1
            if (
                host_http_total[ep] == host_5xx_window
                and (host_http_5xx[ep] / host_5xx_window) >= host_5xx_ratio
            ):
                tripped_hosts.add(ep)
                return True
            return False

    def build_path_chain(node_url: str, leaf_url: str = "") -> tuple[str, ...]:
        chain: list[str] = []
        seen_nodes: set[str] = set()
        with state_cond:
            cur = node_url
            while cur and cur not in seen_nodes and len(chain) < 12:
                seen_nodes.add(cur)
                chain.append(cur)
                cur = parent_map.get(cur, "")
        chain.reverse()
        if leaf_url and leaf_url not in seen_nodes:
            chain.append(leaf_url)
        return tuple(chain)

    def _parent_of(url: str) -> str:
        with state_cond:
            return parent_map.get(url, "")

    def enqueue_page_locked(
        url: str, depth: int, score: int, parent_url: str = ""
    ) -> None:
        nonlocal seq_counter, total_planned
        if (not pages_unlimited and len(visited_pages) >= max_pages) or len(
            queued_pages
        ) >= max_queue_buffer:
            return
        ep = _endpoint_of(url)
        if ep and ep in tripped_hosts:
            return
        if url in queued_pages:
            return
        queued_pages.add(url)
        parent_map.setdefault(url, parent_url)
        seq_counter += 1
        heapq.heappush(pq, (-score, depth, seq_counter, url))
        if pages_unlimited or len(queued_pages) <= max_pages:
            total_planned += 1
        state_cond.notify_all()

    def handle_attachment_fetch(
        att_url: str,
        att_score: int,
        att_text: str,
        referrer_url: str,
        page_title: str,
        client: SafeHttpClient,
    ) -> bool:
        """Fetch and audit one attachment. Return False if cancelled."""
        nonlocal completed
        if cancel_event is not None and cancel_event.is_set():
            return False
        if is_host_tripped(att_url):
            with state_cond:
                completed += 1
            return True

        try:
            wait_if_paused(pause_event, cancel_event)
        except InterruptedError:
            return False

        emit(att_url, "scanning_attachment")
        ref_header = referrer_url if (referrer_url and referrer_url != att_url) else ""
        try:
            att_resp = client.fetch(
                att_url,
                cancel_event=cancel_event,
                pause_event=pause_event,
                skip_non_document_mime=True,
                referer=ref_header,
            )
            if att_resp.status_code < 500:
                record_host_success(att_url)
        except InterruptedError:
            return False
        except UnsupportedContentTypeError as exc:
            with state_cond:
                completed += 1
            manual_reason = ""
            if exc.mime in _LEGACY_OFFICE_MIMES:
                manual_reason = "legacy_office"
            elif exc.mime in _ARCHIVE_MIMES:
                manual_reason = "archive"
            if manual_reason:
                should_record = False
                with state_cond:
                    if att_url not in recorded_manual_urls:
                        recorded_manual_urls.add(att_url)
                        should_record = True
                if should_record:
                    fallback_note = (
                        f"旧版 Office 附件 ({exc.mime})"
                        if manual_reason == "legacy_office"
                        else f"压缩包附件 ({exc.mime})"
                    )
                    record_report(
                        SourceReport(
                            source=att_url,
                            source_type=manual_reason,
                            manual_review_reason=manual_reason,
                            referrer=referrer_url,
                            note=att_text or page_title or fallback_note,
                            url=att_url,
                            path_chain=build_path_chain(referrer_url, att_url),
                        )
                    )
            return True
        except SizeLimitExceededError as exc:
            with state_cond:
                completed += 1
            note_text = att_text or page_title or f"文档体积超过上限 ({max_file_size_mb:g} MB)"
            record_report(
                SourceReport(
                    source=att_url,
                    source_type="attachment",
                    error=str(exc),
                    manual_review_reason="oversized_doc",
                    referrer=referrer_url,
                    note=note_text,
                    url=att_url,
                    path_chain=build_path_chain(referrer_url, att_url),
                )
            )
            return True
        except (requests.exceptions.ConnectionError,) as exc:
            tripped_now = record_host_conn_failure(att_url)
            msg = str(exc)
            if tripped_now:
                msg += "（该子站连续连接失败，已自动熔断跳过后续同域链接）"
            with state_cond:
                completed += 1
            record_report(
                SourceReport(
                    source=att_url,
                    source_type="attachment",
                    error=msg,
                    referrer=referrer_url,
                    url=att_url,
                )
            )
            return True
        except (ScopeViolationError, requests.RequestException) as exc:
            with state_cond:
                completed += 1
            record_report(
                SourceReport(
                    source=att_url,
                    source_type="attachment",
                    error=str(exc),
                    referrer=referrer_url,
                    url=att_url,
                )
            )
            return True

        with state_cond:
            completed += 1

        tripped_5xx = record_host_http_status(att_resp.url, att_resp.status_code)
        if att_resp.status_code >= 400:
            err_msg = f"HTTP {att_resp.status_code}"
            if tripped_5xx:
                err_msg += "（目标站点连续返回 502/503/504，疑似后端故障，已自动中止该主机后续抓取，建议稍后重试）"
            record_report(
                SourceReport(
                    source=att_resp.url,
                    source_type="attachment",
                    error=err_msg,
                    url=att_resp.url,
                    status_code=att_resp.status_code,
                    content_length=len(att_resp.content),
                    referrer=referrer_url,
                )
            )
            return True

        att_fmt = detect_format(
            att_resp.content,
            filename=att_resp.filename or att_resp.url,
            content_type=att_resp.content_type,
        )
        src_label = _report_source_label(att_resp.url, att_resp.filename)
        nav_note = att_text or page_title
        if att_fmt in _SUPPORTED_DOC_FORMATS:
            digest = hashlib.sha256(att_resp.content).hexdigest()
            dup_of: str | None = None
            with state_cond:
                dup_of = seen_att_hashes.get(digest)
                if dup_of is None:
                    seen_att_hashes[digest] = src_label
            if dup_of is not None:
                record_report(
                    SourceReport(
                        source=src_label,
                        source_type=att_fmt,
                        url=att_resp.url,
                        status_code=att_resp.status_code,
                        content_length=len(att_resp.content),
                        referrer=referrer_url,
                        note=f"与 {dup_of} 内容完全一致，已跳过重复解析",
                        duplicate_of=dup_of,
                    )
                )
                return True

            report = scan_bytes(
                att_resp.content,
                source=src_label,
                filename=att_resp.filename or att_resp.url,
                content_type=att_resp.content_type,
                strict_bank_context=strict_bank_context,
                enabled_types=enabled_types,
                referrer=referrer_url,
                note=nav_note,
                url=att_resp.url,
                status_code=att_resp.status_code,
                content_length=len(att_resp.content),
            )
            if report.findings or report.needs_manual_review:
                report = replace(
                    report,
                    path_chain=build_path_chain(referrer_url, att_resp.url),
                )
            record_report(report)
        elif att_fmt == "html":
            report = scan_bytes(
                att_resp.content,
                source=src_label,
                filename=att_resp.filename or att_resp.url,
                content_type=att_resp.content_type,
                strict_bank_context=strict_bank_context,
                enabled_types=enabled_types,
                referrer=referrer_url,
                note=nav_note,
                url=att_resp.url,
                status_code=att_resp.status_code,
                content_length=len(att_resp.content),
            )
            if (
                report.unmasked_count == 0
                and _is_high_value_attachment(att_url, att_text, page_title, att_score)
                and _looks_like_captcha_html(att_resp.content)
            ):
                label_hint = att_text or page_title or "高价值附件下载页"
                report = replace(
                    report,
                    manual_review_reason="captcha",
                    referrer=referrer_url,
                    note=f"{label_hint}（遇到验证码/校验拦截，请人工核验）",
                )
            if report.findings or report.needs_manual_review:
                report = replace(
                    report,
                    path_chain=build_path_chain(referrer_url, att_resp.url),
                )
            record_report(report)
        return True

    def handle_fetched_page(
        resp: FetchResponse,
        depth: int,
        client: SafeHttpClient,
        *,
        page_score_self: int = 0,
    ) -> None:
        nonlocal total_planned
        parsed_resp = urlparse(resp.url)
        origin = f"{parsed_resp.scheme}://{parsed_resp.netloc}"
        with state_cond:
            if origin not in seen_origins:
                seen_origins.add(origin)
                discovered_origins.append(origin)

        tripped_5xx = record_host_http_status(resp.url, resp.status_code)
        if resp.status_code >= 400:
            err_msg = f"HTTP {resp.status_code}"
            if tripped_5xx:
                err_msg += "（目标站点连续返回 502/503/504，疑似后端故障，已自动中止该主机后续抓取，建议稍后重试）"
            record_report(
                SourceReport(
                    source=resp.url,
                    source_type="url",
                    error=err_msg,
                    url=resp.url,
                    status_code=resp.status_code,
                    content_length=len(resp.content),
                    referrer=_parent_of(resp.url),
                )
            )
            return

        fmt = detect_format(
            resp.content,
            filename=resp.filename or resp.url,
            content_type=resp.content_type,
        )
        if fmt in _SUPPORTED_DOC_FORMATS:
            report = scan_bytes(
                resp.content,
                source=_report_source_label(resp.url, resp.filename),
                filename=resp.filename or resp.url,
                content_type=resp.content_type,
                strict_bank_context=strict_bank_context,
                enabled_types=enabled_types,
                referrer=_parent_of(resp.url),
                url=resp.url,
                status_code=resp.status_code,
                content_length=len(resp.content),
            )
            if report.findings or report.needs_manual_review:
                report = replace(report, path_chain=build_path_chain(resp.url))
            record_report(report)
            return

        if fmt != "html":
            return

        # Single-pass HTML parsing: extract links & title before scan_html_soup mutates soup.
        raw_text = _decode_text(resp.content)
        soup = BeautifulSoup(raw_text, HTML_PARSER)
        att_scored, page_items, manual_links, page_title = (
            _extract_page_resources_from_soup(soup, raw_text, resp.url)
        )
        html_report = scan_html_soup(
            soup,
            source=resp.url,
            strict_bank_context=strict_bank_context,
            enabled_types=enabled_types,
            status_code=resp.status_code,
            content_length=len(resp.content),
            referrer=_parent_of(resp.url),
            note=page_title,
            url=resp.url,
        )
        if html_report.findings or html_report.needs_manual_review:
            html_report = replace(html_report, path_chain=build_path_chain(resp.url))
        record_report(html_report)

        # Record legacy Office / archive links into manual review WITHOUT downloading them.
        new_manual_reports: list[SourceReport] = []
        if manual_links:
            with state_cond:
                for m_reason, _, m_url, m_text in manual_links:
                    if (
                        not client.is_url_allowed(m_url)
                        or _endpoint_of(m_url) in tripped_hosts
                        or m_url in recorded_manual_urls
                    ):
                        continue
                    recorded_manual_urls.add(m_url)
                    ext = Path(urlparse(m_url).path).suffix.lstrip(".").lower()
                    new_manual_reports.append(
                        SourceReport(
                            source=m_url,
                            source_type=ext or m_reason,
                            manual_review_reason=m_reason,
                            referrer=resp.url,
                            note=m_text or page_title,
                            url=m_url,
                        )
                    )
        for m_report in new_manual_reports:
            record_report(
                replace(
                    m_report,
                    path_chain=build_path_chain(resp.url, m_report.source),
                )
            )

        # Claim attachment batch atomically under state_cond, then enqueue next pages
        # BEFORE downloading attachments so concurrent workers stay busy.
        att_batch: list[tuple[int, str, str]] = []
        with state_cond:
            in_scope_atts = [
                (att_score, att_url, att_text)
                for att_score, att_url, att_text in att_scored
                if client.is_url_allowed(att_url)
                and att_url not in visited_attachments
                and _endpoint_of(att_url) not in tripped_hosts
            ]
            if atts_unlimited:
                att_batch = in_scope_atts
            else:
                remaining_att_slots = max(0, max_attachments - len(visited_attachments))
                att_batch = in_scope_atts[:remaining_att_slots]
            for _, att_url, _ in att_batch:
                visited_attachments.add(att_url)
            total_planned += len(att_batch)

            if depth < max_depth and (pages_unlimited or len(visited_pages) < max_pages):
                inherited_bonus = (
                    min(12, max(0, page_score_self) // 3) if depth > 0 else 0
                )
                for page_score, next_page, link_text in page_items:
                    if (
                        next_page in queued_pages
                        or _endpoint_of(next_page) in tripped_hosts
                        or not client.is_url_allowed(next_page)
                    ):
                        continue
                    pag_key = _pagination_key(next_page, link_text)
                    if pag_key is not None:
                        if (
                            max_pagination_pages > 0
                            and pagination_counts[pag_key] >= max_pagination_pages
                        ):
                            continue
                        pagination_counts[pag_key] += 1
                        next_depth = depth
                    else:
                        next_depth = depth + 1
                    next_score = page_score + inherited_bonus
                    if (
                        _clean_pagination_label(link_text)
                        in ("下一页", "下页", "上一页", "上页", "尾页", "末页", "next", "prev")
                        and page_score_self >= 15
                    ):
                        next_score = max(next_score, page_score_self - 2, 18)
                    enqueue_page_locked(
                        next_page, next_depth, next_score, parent_url=resp.url
                    )

        for att_score, att_url, att_text in att_batch:
            if not handle_attachment_fetch(
                att_url, att_score, att_text, resp.url, page_title, client
            ):
                return

    def run_sitemap_discovery(client: SafeHttpClient) -> bool:
        """Run supplemental sitemap discovery once. Return False if cancelled."""
        nonlocal total_planned, sitemap_checked
        with state_cond:
            if not use_sitemap or sitemap_checked or not discovered_origins:
                return True
            origins_copy = list(discovered_origins)
            sitemap_checked = True

        sm_atts, sm_pages = discover_sitemap_urls(
            client,
            origins_copy,
            cancel_event=cancel_event,
            pause_event=pause_event,
        )
        with state_cond:
            for page_score, sm_page in sm_pages:
                if max_depth > 0:
                    enqueue_page_locked(
                        sm_page,
                        1,
                        page_score,
                        parent_url=urljoin(sm_page, "/sitemap.xml"),
                    )
            sm_batch: list[tuple[int, str]] = []
            if sm_atts and (atts_unlimited or len(visited_attachments) < max_attachments):
                candidates = (
                    sm_atts
                    if atts_unlimited
                    else sm_atts[: max_attachments - len(visited_attachments)]
                )
                for att_score, att_url in candidates:
                    if att_url not in visited_attachments:
                        visited_attachments.add(att_url)
                        sm_batch.append((att_score, att_url))
                        total_planned += 1

        for att_score, att_url in sm_batch:
            if not handle_attachment_fetch(
                att_url, att_score, "", att_url, "", client
            ):
                return False
        return True

    def worker_loop(client: SafeHttpClient) -> None:
        nonlocal active_workers, completed
        while True:
            try:
                wait_if_paused(pause_event, cancel_event)
            except InterruptedError:
                with state_cond:
                    state_cond.notify_all()
                return

            url_to_fetch: str | None = None
            depth = 0
            page_score_self = 0

            with state_cond:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        state_cond.notify_all()
                        return
                    if pause_event is not None and pause_event.is_set():
                        break
                    if not pages_unlimited and len(visited_pages) >= max_pages:
                        state_cond.notify_all()
                        return
                    if not pq:
                        if active_workers == 0:
                            state_cond.notify_all()
                            return
                        state_cond.wait(timeout=0.15)
                        continue

                    top_neg_score = pq[0][0]
                    if (
                        not pages_unlimited
                        and active_workers > 0
                        and (-top_neg_score) <= 0
                        and (max_pages - len(visited_pages)) <= worker_count * 2
                    ):
                        state_cond.wait(timeout=0.1)
                        continue

                    neg_score, depth, _, candidate = heapq.heappop(pq)
                    if candidate in visited_pages:
                        continue
                    if _endpoint_of(candidate) in tripped_hosts:
                        continue
                    visited_pages.add(candidate)
                    url_to_fetch = candidate
                    page_score_self = -neg_score
                    active_workers += 1
                    break

            if url_to_fetch is None:
                continue

            try:
                emit(url_to_fetch, "fetching_page")
                parent_ref = _parent_of(url_to_fetch)
                try:
                    resp = client.fetch(
                        url_to_fetch,
                        cancel_event=cancel_event,
                        pause_event=pause_event,
                        skip_non_document_mime=True,
                    )
                    if resp.status_code < 500:
                        record_host_success(url_to_fetch)
                    if resp.url != url_to_fetch:
                        with state_cond:
                            parent_map.setdefault(resp.url, parent_ref)
                except InterruptedError:
                    return
                except UnsupportedContentTypeError as exc:
                    with state_cond:
                        completed += 1
                    manual_reason = ""
                    if exc.mime in _LEGACY_OFFICE_MIMES:
                        manual_reason = "legacy_office"
                    elif exc.mime in _ARCHIVE_MIMES:
                        manual_reason = "archive"
                    if manual_reason:
                        should_record = False
                        with state_cond:
                            if url_to_fetch not in recorded_manual_urls:
                                recorded_manual_urls.add(url_to_fetch)
                                should_record = True
                        if should_record:
                            record_report(
                                SourceReport(
                                    source=url_to_fetch,
                                    source_type=manual_reason,
                                    manual_review_reason=manual_reason,
                                    referrer=parent_ref,
                                    note=f"非 HTML 文档类型 ({exc.mime})",
                                    url=url_to_fetch,
                                    path_chain=build_path_chain(url_to_fetch),
                                )
                            )
                    continue
                except SizeLimitExceededError as exc:
                    with state_cond:
                        completed += 1
                    record_report(
                        SourceReport(
                            source=url_to_fetch,
                            source_type="url",
                            error=str(exc),
                            manual_review_reason="oversized_doc",
                            referrer=parent_ref,
                            note=f"目标资源体积超过上限 ({max_file_size_mb:g} MB)",
                            url=url_to_fetch,
                            path_chain=build_path_chain(url_to_fetch),
                        )
                    )
                    continue
                except requests.exceptions.ConnectionError as exc:
                    tripped_now = record_host_conn_failure(url_to_fetch)
                    msg = str(exc)
                    if tripped_now:
                        msg += "（该子站连续连接失败，已自动熔断跳过后续同域链接）"
                    with state_cond:
                        completed += 1
                    record_report(
                        SourceReport(
                            source=url_to_fetch,
                            source_type="url",
                            error=msg,
                            referrer=parent_ref,
                            url=url_to_fetch,
                        )
                    )
                    continue
                except (ScopeViolationError, requests.RequestException) as exc:
                    with state_cond:
                        completed += 1
                    record_report(
                        SourceReport(
                            source=url_to_fetch,
                            source_type="url",
                            error=str(exc),
                            referrer=parent_ref,
                            url=url_to_fetch,
                        )
                    )
                    continue

                with state_cond:
                    completed += 1
                handle_fetched_page(
                    resp,
                    depth,
                    client,
                    page_score_self=page_score_self,
                )
                if use_sitemap:
                    run_sitemap_discovery(client)
            finally:
                with state_cond:
                    active_workers -= 1
                    state_cond.notify_all()

    with SafeHttpClient(
        allowed_hosts=effective_hosts,
        allow_subdomains=allow_subdomains,
        rate_limit_qps=rate_limit_qps,
        timeout=timeout,
        max_bytes=max_bytes,
    ) as client:
        if client_callback is not None:
            client_callback(client)
        for group in expanded_groups:
            try:
                wait_if_paused(pause_event, cancel_event)
            except InterruptedError:
                emit("", "cancelled")
                with state_cond:
                    return _build_scan_result()

            if len(group) == 1:
                with state_cond:
                    enqueue_page_locked(group[0], 0, 100, parent_url="")
                continue

            with state_cond:
                total_planned += 1
            resolved_resp: FetchResponse | None = None
            last_error = ""
            for candidate_url in group:
                try:
                    wait_if_paused(pause_event, cancel_event)
                except InterruptedError:
                    emit(candidate_url, "cancelled")
                    with state_cond:
                        return _build_scan_result()
                emit(candidate_url, "fetching_page")
                try:
                    resp = client.fetch(
                        candidate_url,
                        cancel_event=cancel_event,
                        pause_event=pause_event,
                        skip_non_document_mime=True,
                    )
                    if resp.status_code < 500:
                        record_host_success(candidate_url)
                    if resp.status_code < 400:
                        resolved_resp = resp
                        break
                    record_host_http_status(candidate_url, resp.status_code)
                    last_error = f"HTTP {resp.status_code}"
                except InterruptedError:
                    emit(candidate_url, "cancelled")
                    with state_cond:
                        return _build_scan_result()
                except (
                    ScopeViolationError,
                    SizeLimitExceededError,
                    UnsupportedContentTypeError,
                    requests.RequestException,
                ) as exc:
                    last_error = str(exc)

            with state_cond:
                completed += 1
            if resolved_resp is None:
                record_report(
                    SourceReport(
                        source=group[0],
                        source_type="url",
                        error=last_error or "无法连接目标站点",
                        url=group[0],
                    )
                )
            else:
                with state_cond:
                    queued_pages.add(resolved_resp.url)
                    visited_pages.add(resolved_resp.url)
                    parent_map.setdefault(resolved_resp.url, "")
                handle_fetched_page(resolved_resp, 0, client)

        if not run_sitemap_discovery(client):
            emit("", "cancelled")
            with state_cond:
                return _build_scan_result()

        if worker_count == 1:
            worker_loop(client)
        else:
            threads = [
                threading.Thread(
                    target=worker_loop,
                    args=(client,),
                    daemon=True,
                    name=f"ruasecbox-worker-{idx}",
                )
                for idx in range(worker_count)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

    final_stage = "cancelled" if (cancel_event and cancel_event.is_set()) else "done"
    emit("", final_stage)
    with state_cond:
        return _build_scan_result()
