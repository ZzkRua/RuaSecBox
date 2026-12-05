"""Reusable scope-enforced, rate-limited, streaming HTTP client."""

import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote, urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter


class ScopeViolationError(ValueError):
    """Raised when a URL or redirect target leaves the authorized scope."""


class SizeLimitExceededError(ValueError):
    """Raised when a remote response exceeds the configured byte limit."""


class UnsupportedContentTypeError(ValueError):
    """Raised when streaming response headers indicate a non-document MIME type."""

    def __init__(self, message: str, *, mime: str = "") -> None:
        super().__init__(message)
        self.mime = mime


DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DEFAULT_AUDIT_HEADER = "RuaSecBox/0.1 (Authorized Security Audit)"


@dataclass(frozen=True)
class FetchResponse:
    """In-memory HTTP response payload and resolved attachment metadata."""

    url: str
    status_code: int
    content_type: str
    content_disposition: str
    filename: str
    content: bytes


_DISPOSITION_STAR_RE = re.compile(
    r"filename\*\s*=\s*(?:[A-Za-z0-9_-]+'')?\"?([^\";\r\n]+)\"?",
    re.IGNORECASE,
)
_DISPOSITION_PLAIN_RE = re.compile(
    r"filename\s*=\s*(?:\"([^\"]*)\"|([^;\r\n]+))",
    re.IGNORECASE,
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Never include application/octet-stream here: extensionless CMS attachments use it.
_NON_DOCUMENT_MIME_PREFIXES = ("image/", "video/", "audio/", "font/")
_NON_DOCUMENT_EXACT_MIMES = frozenset(
    {
        "text/css",
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/zip",
        "application/x-zip-compressed",
        "application/x-rar-compressed",
        "application/vnd.rar",
        "application/x-7z-compressed",
        "application/x-tar",
        "application/gzip",
        "application/x-msdownload",
        "application/vnd.android.package-archive",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    }
)


def wait_if_paused(
    pause_event: threading.Event | None,
    cancel_event: threading.Event | None = None,
) -> None:
    """Block cleanly while ``pause_event`` is set, waking immediately on cancel."""
    while pause_event is not None and pause_event.is_set():
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("扫描已取消")
        if cancel_event is not None:
            cancel_event.wait(0.15)
        else:
            time.sleep(0.15)
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("扫描已取消")


def normalize_host(url_or_host: str) -> str:
    """Extract lowercase hostname (without port) from a URL or host string."""
    raw = url_or_host.strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").lower()
    if raw.startswith("*."):
        return "*." + (urlparse(f"http://{raw[2:]}").hostname or "").lower()
    return (urlparse(f"http://{raw}").hostname or "").lower()


def extract_filename_from_disposition(header: str) -> str:
    """Extract a safe basename from an HTTP ``Content-Disposition`` header."""
    if not header:
        return ""

    star_match = _DISPOSITION_STAR_RE.search(header)
    if star_match:
        raw_name = unquote(star_match.group(1).strip(), encoding="utf-8", errors="replace")
        return Path(raw_name.replace("\\", "/")).name

    plain_match = _DISPOSITION_PLAIN_RE.search(header)
    if plain_match:
        raw_name = (plain_match.group(1) or plain_match.group(2) or "").strip()
        raw_name = unquote(raw_name, encoding="utf-8", errors="replace")
        return Path(raw_name.replace("\\", "/")).name

    return ""


def _is_non_document_mime(content_type: str) -> str | None:
    if not content_type:
        return None
    mime = content_type.split(";", 1)[0].strip().lower()
    if not mime:
        return None
    if mime.startswith(_NON_DOCUMENT_MIME_PREFIXES) or mime in _NON_DOCUMENT_EXACT_MIMES:
        return mime
    return None


class SafeHttpClient:
    """Thread-safe HTTP client enforcing host scope, rate limit, and byte limits."""

    def __init__(
        self,
        *,
        allowed_hosts: Iterable[str],
        allow_subdomains: bool = False,
        rate_limit_qps: float = 1.5,
        timeout: float | tuple[float, float] = 10.0,
        connect_timeout: float = 3.5,
        max_bytes: int = 10 * 1024 * 1024,
        max_redirects: int = 5,
        user_agent: str = DEFAULT_USER_AGENT,
        audit_header: str = DEFAULT_AUDIT_HEADER,
        trust_env: bool = True,
    ) -> None:
        self.exact_hosts: set[str] = set()
        self.wildcard_hosts: set[str] = set()
        for entry in allowed_hosts:
            norm = normalize_host(entry)
            if not norm:
                continue
            if norm.startswith("*.") and len(norm) > 2:
                self.wildcard_hosts.add(norm[2:])
            else:
                self.exact_hosts.add(norm)

        self.allow_subdomains = allow_subdomains
        self.rate_limit_qps = rate_limit_qps
        self.min_interval = (1.0 / rate_limit_qps) if rate_limit_qps > 0 else 0.0
        self.timeout = timeout
        self.connect_timeout = max(0.2, float(connect_timeout))
        self.max_bytes = max(1, int(max_bytes))
        self.max_redirects = max(0, int(max_redirects))
        self._user_agent = user_agent
        self._audit_header = audit_header
        self._trust_env = trust_env

        self._cookie_jar = requests.cookies.RequestsCookieJar()
        self._local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()

        self._rate_lock = threading.Lock()
        self._host_locks: dict[str, threading.Lock] = {}
        self._host_last_ts: dict[str, float] = {}

    def _get_session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=24, pool_maxsize=24)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            session.trust_env = self._trust_env
            session.cookies = self._cookie_jar
            headers: dict[str, str] = {
                "User-Agent": self._user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9",
            }
            if self._audit_header:
                headers["X-Audit-By"] = self._audit_header
            session.headers.update(headers)
            self._local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    @property
    def effective_timeout(self) -> tuple[float, float]:
        if isinstance(self.timeout, tuple):
            return (float(self.timeout[0]), float(self.timeout[1]))
        read_t = max(0.2, float(self.timeout))
        return (min(self.connect_timeout, read_t), read_t)

    def close(self) -> None:
        with self._sessions_lock:
            for session in self._sessions:
                session.close()
            self._sessions.clear()

    def __enter__(self) -> "SafeHttpClient":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def is_url_allowed(self, url: str) -> bool:
        """Return True iff ``url`` uses http(s) and matches the host allowlist."""
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        if host in self.exact_hosts:
            return True
        if self.allow_subdomains and any(
            host.endswith(f".{allowed}") for allowed in self.exact_hosts
        ):
            return True
        if any(
            host == base or host.endswith(f".{base}") for base in self.wildcard_hosts
        ):
            return True
        return False

    def set_rate_limit(self, rate_limit_qps: float) -> None:
        """Update per-host request rate limit thread-safely (0 means unlimited)."""
        qps = max(0.0, float(rate_limit_qps))
        with self._rate_lock:
            self.rate_limit_qps = qps
            self.min_interval = (1.0 / qps) if qps > 0 else 0.0

    def _get_host_lock(self, host: str) -> threading.Lock:
        with self._rate_lock:
            lock = self._host_locks.get(host)
            if lock is None:
                lock = threading.Lock()
                self._host_locks[host] = lock
            return lock

    def _wait_rate_limit(
        self,
        host: str,
        cancel_event: threading.Event | None,
        pause_event: threading.Event | None = None,
    ) -> None:
        with self._rate_lock:
            if self.min_interval <= 0:
                return
        host_key = host or "_default"
        host_lock = self._get_host_lock(host_key)
        with host_lock:
            wait_if_paused(pause_event, cancel_event)
            with self._rate_lock:
                interval = self.min_interval
            if interval <= 0:
                return
            now = time.monotonic()
            remaining = interval - (now - self._host_last_ts.get(host_key, 0.0))
            if remaining > 0:
                if cancel_event is not None:
                    cancel_event.wait(remaining)
                else:
                    time.sleep(remaining)
            self._host_last_ts[host_key] = time.monotonic()

    def _size_limit_message(self, url: str) -> str:
        mb = self.max_bytes / (1024 * 1024)
        return f"响应体积超过上限 ({mb:.1f} MB / {self.max_bytes} bytes): {url}"

    def fetch(
        self,
        url: str,
        *,
        cancel_event: threading.Event | None = None,
        pause_event: threading.Event | None = None,
        skip_non_document_mime: bool = False,
        referer: str = "",
    ) -> FetchResponse:
        """Fetch an authorized URL in memory, validating every redirect hop."""
        current_url = url
        session = self._get_session()
        req_timeout = self.effective_timeout

        for hop in range(self.max_redirects + 1):
            wait_if_paused(pause_event, cancel_event)
            if not self.is_url_allowed(current_url):
                raise ScopeViolationError(f"目标超出授权域名白名单: {current_url}")

            host = (urlparse(current_url).hostname or "").lower()
            self._wait_rate_limit(host, cancel_event, pause_event)
            wait_if_paused(pause_event, cancel_event)

            request_kwargs: dict[str, object] = {
                "timeout": req_timeout,
                "stream": True,
                "allow_redirects": False,
            }
            if referer:
                request_kwargs["headers"] = {"Referer": referer}
            if host in _LOOPBACK_HOSTS:
                request_kwargs["proxies"] = {"http": None, "https": None}

            resp = session.get(current_url, **request_kwargs)
            try:
                if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                    if hop >= self.max_redirects:
                        raise ScopeViolationError(
                            f"重定向次数超过上限 ({self.max_redirects}): {current_url}"
                        )
                    next_url = urljoin(current_url, resp.headers["Location"])
                    if not self.is_url_allowed(next_url):
                        raise ScopeViolationError(
                            f"重定向目标超出授权范围: {next_url}"
                        )
                    current_url = next_url
                    continue

                content_type = resp.headers.get("Content-Type", "")
                if skip_non_document_mime:
                    skipped_mime = _is_non_document_mime(content_type)
                    if skipped_mime is not None:
                        raise UnsupportedContentTypeError(
                            f"非文档资源类型 ({skipped_mime}): {current_url}",
                            mime=skipped_mime,
                        )

                content_length = resp.headers.get("Content-Length", "").strip()
                if content_length.isdigit() and int(content_length) > self.max_bytes:
                    raise SizeLimitExceededError(self._size_limit_message(current_url))

                buf = bytearray()
                for chunk in resp.iter_content(chunk_size=65536):
                    wait_if_paused(pause_event, cancel_event)
                    if not chunk:
                        continue
                    buf.extend(chunk)
                    if len(buf) > self.max_bytes:
                        raise SizeLimitExceededError(self._size_limit_message(current_url))

                disposition = resp.headers.get("Content-Disposition", "")
                filename = extract_filename_from_disposition(disposition)
                if not filename:
                    filename = Path(urlparse(current_url).path).name

                return FetchResponse(
                    url=current_url,
                    status_code=resp.status_code,
                    content_type=content_type,
                    content_disposition=disposition,
                    filename=filename,
                    content=bytes(buf),
                )
            finally:
                resp.close()

        raise ScopeViolationError(f"重定向次数异常: {url}")
