"""End-to-end localhost tests for SafeHttpClient, web_scanner, and extensionless attachments."""

import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import time
from urllib.parse import urlparse

from docx import Document
from openpyxl import Workbook

from ruasecbox.core.models import FindingType
from ruasecbox.core.http_client import (
    SafeHttpClient,
    ScopeViolationError,
    UnsupportedContentTypeError,
    extract_filename_from_disposition,
)
from ruasecbox.core.reporter import (
    format_terminal_summary,
    render_json_report,
    render_markdown_report,
)
from ruasecbox.modules.leak.parsers import HTML_PARSER
from ruasecbox.modules.leak.validators import compute_cn_id_checksum, luhn_checksum_valid
from ruasecbox.modules.leak.web_scanner import (
    ScanProgress,
    derive_allowed_hosts,
    normalize_target_input,
    scan_urls,
)


def _make_synthetic_id(prefix17: str) -> str:
    return prefix17 + compute_cn_id_checksum(prefix17)


def _make_synthetic_luhn(prefix_without_check: str) -> str:
    for digit in "0123456789":
        candidate = prefix_without_check + digit
        if luhn_checksum_valid(candidate):
            return candidate
    raise AssertionError("Failed to build Luhn number")


def _make_xlsx_bytes(rows: list[list[object]]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    for row in rows:
        ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()
    return buf.getvalue()


def _make_docx_bytes(paragraphs: list[str]) -> bytes:
    doc = Document()
    for p in paragraphs:
        doc.add_paragraph(p)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _make_minimal_pdf_bytes(lines: list[str]) -> bytes:
    stream_lines = ["BT", "/F1 12 Tf", "72 720 Td", "14 TL"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream_lines.append(f"({escaped}) Tj" if idx == 0 else f"T* ({escaped}) Tj")
    stream_lines.append("ET")
    stream_bytes = ("\n".join(stream_lines) + "\n").encode("latin1")
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin1")
            + stream_bytes
            + b"endstream\nendobj\n"
        ),
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin1"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin1"))
    buf.write(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("latin1")
    )
    return buf.getvalue()


class WebScannerTests(unittest.TestCase):
    server: ThreadingHTTPServer
    server_thread: threading.Thread
    base_url: str
    syn_id: str
    syn_phone: str
    syn_card: str
    routes: dict[str, tuple[int, dict[str, str], bytes]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.syn_id = _make_synthetic_id("61010220000229001")
        cls.syn_phone = "13912345678"
        cls.syn_card = _make_synthetic_luhn("622202001111222")

        xlsx_data = _make_xlsx_bytes([["姓名", "身份证号", "银行卡号"], ["测试", cls.syn_id, cls.syn_card]])
        docx_data = _make_docx_bytes([f"公示身份证号: {cls.syn_id}"])
        pdf_data = _make_minimal_pdf_bytes([f"ID {cls.syn_id}"])
        csv_data = "姓名,身份证号\n王五,610102********1234\n".encode("utf-8")
        huge_data = ("测试超限文本\n" * 6000).encode("utf-8")

        notices_html = (
            "<html><body><h1>通知公告</h1>"
            "<a href='/article/1'>助学金公示详情</a>"
            "<a href='/redirect-out'>外链跳转</a>"
            "</body></html>"
        ).encode("utf-8")

        article_html = (
            f"<html><body><p>联系人电话：{cls.syn_phone}</p>"
            "<a href='/files/grant.xlsx'>附件1：资助表</a>"
            "<a href='/system/_content/download.jsp?id=99'>附件2：名单</a>"
            "<a href='/download?id=100'>附件3：说明</a>"
            "<a href='/files/masked.csv'>附件4：已脱敏名单</a>"
            "<a href='/files/huge.txt'>附件5：超大文件</a>"
            "<a href='http://out-of-scope.invalid/secret.txt'>站外文件</a>"
            "</body></html>"
        ).encode("utf-8")

        cls.routes = {
            "/notices": (200, {"Content-Type": "text/html; charset=utf-8"}, notices_html),
            "/article/1": (200, {"Content-Type": "text/html; charset=utf-8"}, article_html),
            "/files/grant.xlsx": (
                200,
                {
                    "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                },
                xlsx_data,
            ),
            "/system/_content/download.jsp?id=99": (
                200,
                {
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": "attachment; filename*=UTF-8''%E5%85%AC%E7%A4%BA%E5%90%8D%E5%8D%95.docx",
                },
                docx_data,
            ),
            "/download?id=100": (
                200,
                {"Content-Type": "application/octet-stream"},
                pdf_data,
            ),
            "/files/masked.csv": (200, {"Content-Type": "text/csv; charset=utf-8"}, csv_data),
            "/files/huge.txt": (200, {"Content-Type": "text/plain; charset=utf-8"}, huge_data),
            "/redirect-out": (302, {"Location": "http://evil.invalid/leak.txt"}, b""),
        }

        routes = cls.routes

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                if key not in routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, headers, body = routes[key]
                self.send_response(status)
                for h_key, h_val in headers.items():
                    self.send_header(h_key, h_val)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_disposition_filename_extraction(self) -> None:
        self.assertEqual(
            extract_filename_from_disposition(
                "attachment; filename*=UTF-8''%E5%85%AC%E7%A4%BA%E5%90%8D%E5%8D%95.docx"
            ),
            "公示名单.docx",
        )
        self.assertEqual(
            extract_filename_from_disposition('attachment; filename="../evil/report.xlsx"'),
            "report.xlsx",
        )

    def test_scope_redirect_blocked_and_depth_zero(self) -> None:
        with SafeHttpClient(allowed_hosts=["127.0.0.1"], rate_limit_qps=0) as client:
            with self.assertRaises(ScopeViolationError):
                client.fetch(f"{self.base_url}/redirect-out")
            with self.assertRaises(ScopeViolationError):
                client.fetch("http://out-of-scope.invalid/secret.txt")

        res_depth0 = scan_urls([f"{self.base_url}/notices"], max_depth=0, rate_limit_qps=0)
        sources_d0 = [r.source for r in res_depth0.reports]
        self.assertEqual(len(sources_d0), 1)
        self.assertTrue(sources_d0[0].endswith("/notices"))

    def test_depth_one_attachments_and_zero_plaintext(self) -> None:
        events: list[ScanProgress] = []
        result = scan_urls(
            [f"{self.base_url}/notices"],
            max_depth=1,
            rate_limit_qps=0,
            max_file_size_mb=0.05,
            progress_callback=events.append,
        )

        self.assertTrue(any(e.stage == "done" for e in events))
        self.assertTrue(any(e.stage == "scanning_attachment" for e in events))

        sources = [r.source for r in result.reports]
        self.assertTrue(any("/article/1" in s for s in sources))
        self.assertTrue(any("/files/grant.xlsx" in s for s in sources))
        self.assertTrue(any("公示名单.docx" in s for s in sources))
        self.assertTrue(any("/download?id=100" in s for s in sources))
        self.assertTrue(any("/files/masked.csv" in s for s in sources))
        self.assertFalse(any("out-of-scope.invalid" in s for s in sources))

        redirect_reports = [r for r in result.reports if "/redirect-out" in r.source]
        self.assertEqual(len(redirect_reports), 1)
        self.assertIn("授权", redirect_reports[0].error)

        huge_reports = [r for r in result.reports if "/files/huge.txt" in r.source]
        self.assertEqual(len(huge_reports), 1)
        self.assertIn("上限", huge_reports[0].error)

        self.assertGreaterEqual(result.total_unmasked, 5)
        self.assertEqual(result.total_masked, 1)

        term = format_terminal_summary(result)
        md = render_markdown_report(result, show_masked=True)
        js = render_json_report(result)
        for rendered in (term, md, js):
            self.assertNotIn(self.syn_id, rendered)
            self.assertNotIn(self.syn_phone, rendered)
            self.assertNotIn(self.syn_card, rendered)
        parsed = json.loads(js)
        self.assertEqual(parsed["summary"]["total_masked"], 1)

    def test_cancel_event_stops_scan(self) -> None:
        cancel = threading.Event()
        cancel.set()
        events: list[ScanProgress] = []
        result = scan_urls(
            [f"{self.base_url}/notices"],
            rate_limit_qps=0,
            progress_callback=events.append,
            cancel_event=cancel,
        )
        self.assertEqual(result.total_sources, 0)
        self.assertTrue(any(e.stage == "cancelled" for e in events))

    def test_bare_domain_normalization_and_allowed_hosts(self) -> None:
        self.assertEqual(
            normalize_target_input("example.edu.cn"),
            [
                "https://www.example.edu.cn",
                "https://example.edu.cn",
                "http://www.example.edu.cn",
                "http://example.edu.cn",
            ],
        )
        self.assertEqual(
            normalize_target_input("www.example.edu.cn"),
            ["https://www.example.edu.cn", "http://www.example.edu.cn"],
        )
        self.assertEqual(
            normalize_target_input("127.0.0.1:8080/notices"),
            ["http://127.0.0.1:8080/notices"],
        )
        self.assertEqual(normalize_target_input("javascript:alert(1)"), [])
        self.assertEqual(
            derive_allowed_hosts(["https://www.example.edu.cn"], allow_subdomains=True),
            ["example.edu.cn"],
        )
        self.assertEqual(
            derive_allowed_hosts(["http://127.0.0.1:8080"], allow_subdomains=True),
            ["127.0.0.1"],
        )

    def test_priority_queue_deep_cms_local_pdf_and_sitemap(self) -> None:
        syn_id = _make_synthetic_id("61010220000229001")
        pdf_data = _make_minimal_pdf_bytes([f"ID {syn_id}"])

        news_links = "".join(
            f"<a href='/news/{i}.htm'>校园新闻第{i}条</a>" for i in range(1, 9)
        )
        cms_routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    f"<html><body>{news_links}"
                    "<a href='/zizhu/list.htm'>国家助学金公示</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/zizhu/list.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body><a href='/zizhu/list_2.htm'>下一页</a></body></html>"
                ).encode("utf-8"),
            ),
            "/zizhu/list_2.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body><a href='/zizhu/info/1001.htm'>2026年受助学生名单公示</a></body></html>"
                ).encode("utf-8"),
            ),
            "/zizhu/info/1001.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<img src='/__local/F/5A/D2/logo.png'>"
                    "<iframe src='/viewer.html?file=/__local/F/5A/D2/SYNTHETIC_14501.pdf'></iframe>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/__local/F/5A/D2/SYNTHETIC_14501.pdf": (
                200,
                {"Content-Type": "application/pdf"},
                pdf_data,
            ),
            "/robots.txt": (
                200,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"User-agent: *\nSitemap: /sitemap_index.xml\n",
            ),
            "/sitemap_index.xml": (
                200,
                {"Content-Type": "application/xml; charset=utf-8"},
                b"<sitemapindex><sitemap><loc>/sitemap_sub.xml</loc></sitemap></sitemapindex>",
            ),
            "/sitemap_sub.xml": (
                200,
                {"Content-Type": "application/xml; charset=utf-8"},
                b"<urlset><url><loc>/hidden-publicity.html</loc></url></urlset>",
            ),
            "/hidden-publicity.html": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><p>补录公示身份证：{syn_id}</p></body></html>".encode("utf-8"),
            ),
        }
        for i in range(1, 9):
            cms_routes[f"/news/{i}.htm"] = (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                b"<html><body><p>ordinary campus news</p></body></html>",
            )

        class CmsHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                if key not in cms_routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, headers, body = cms_routes[key]
                self.send_response(status)
                for h_k, h_v in headers.items():
                    self.send_header(h_k, h_v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), CmsHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            live_reports = []
            # Bare host:port without http:// + max_pages=4 should still prioritize /zizhu/ -> /__local/...pdf!
            result = scan_urls(
                [f"127.0.0.1:{port}"],
                max_depth=4,
                max_pages=4,
                rate_limit_qps=0,
                report_callback=live_reports.append,
            )
            self.assertGreaterEqual(len(live_reports), 4)
            sources = [r.source for r in result.reports]
            self.assertTrue(any("/__local/F/5A/D2/SYNTHETIC_14501.pdf" in s for s in sources))
            self.assertFalse(any("logo.png" in s for s in sources))
            self.assertGreaterEqual(result.total_unmasked, 1)
            self.assertNotIn(syn_id, format_terminal_summary(result))

            # Sitemap discovery picks up /hidden-publicity.html (also verify unlimited max_pages=0)
            sm_res = scan_urls(
                [f"http://127.0.0.1:{port}/news/1.htm"],
                max_depth=1,
                max_pages=0,
                max_attachments=0,
                rate_limit_qps=0,
                use_sitemap=True,
            )
            self.assertTrue(
                any("/hidden-publicity.html" in r.source for r in sm_res.reports)
            )
            self.assertGreaterEqual(sm_res.total_unmasked, 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_webplus_articles_not_truncated_and_enabled_types(self) -> None:
        syn_id = _make_synthetic_id("61010220000229001")
        syn_phone = "13912345678"
        pdf_data = _make_minimal_pdf_bytes([f"ID {syn_id}"])

        article_links = "".join(
            f"<a href='/info/1025/48{i:02d}.htm'>关于2026年公示通知第{i}号</a>"
            for i in range(1, 11)
        )
        wp_routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/tzgg.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body>{article_links}</body></html>".encode("utf-8"),
            ),
            "/__local/F/5A/D2/LATE_ARTICLE.pdf": (
                200,
                {"Content-Type": "application/pdf"},
                pdf_data,
            ),
        }
        for i in range(1, 10):
            wp_routes[f"/info/1025/48{i:02d}.htm"] = (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><p>联系电话：{syn_phone}</p></body></html>".encode("utf-8"),
            )
        wp_routes["/info/1025/4810.htm"] = (
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            (
                f"<html><body><p>联系电话：{syn_phone}</p>"
                "<a href='/__local/F/5A/D2/LATE_ARTICLE.pdf'>附件下载</a>"
                "</body></html>"
            ).encode("utf-8"),
        )

        class WpHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path not in wp_routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                st, hd, bd = wp_routes[path]
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(bd)))
                self.end_headers()
                self.wfile.write(bd)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), WpHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res = scan_urls(
                [f"http://127.0.0.1:{port}/tzgg.htm"],
                max_depth=2,
                max_pages=20,
                rate_limit_qps=0,
                enabled_types=[FindingType.ID_CARD],
            )
            sources = [r.source for r in res.reports]
            self.assertTrue(any("/info/1025/4810.htm" in s for s in sources))
            self.assertTrue(any("/__local/F/5A/D2/LATE_ARTICLE.pdf" in s for s in sources))
            self.assertEqual(res.attachment_sources, 1)
            self.assertEqual(res.empty_pdf_sources, 0)
            self.assertEqual(res.total_unmasked, 1)
            self.assertNotIn(syn_id, format_terminal_summary(res))
        finally:
            server.shutdown()
            server.server_close()

    def test_select_option_pagination_depth_and_manual_review_checklist(self) -> None:
        syn_id = _make_synthetic_id("61010220000229001")
        valid_pdf = _make_minimal_pdf_bytes([f"ID {syn_id}"])
        empty_pdf = _make_minimal_pdf_bytes([])
        oversized_pdf = b"%PDF-1.4\n" + (b"0" * 60000)

        routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<select><option value='/dept/list.htm'>学生资助中心</option></select>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/dept/list.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/dept/list_2.htm'>下一页</a></body></html>".encode("utf-8"),
            ),
            "/dept/list_2.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/dept/list_3.htm'>下一页</a></body></html>".encode("utf-8"),
            ),
            "/dept/list_3.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<a href='/dept/article/grant.htm'>2026年奖学金初审名单公示</a>"
                    "<a href='/dept/article/video.htm'>宣传视频</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/dept/article/grant.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><head><title>2026年国家奖学金初审名单公示</title></head><body>"
                    "<a href='/download.jsp?id=cap'>附件1：国家奖学金初审名单表</a>"
                    "<a href='/files/scanned.pdf'>附件2：盖章扫描件.pdf</a>"
                    "<a href='/files/huge.pdf'>附件3：超大汇编.pdf</a>"
                    "<a href='/files/video.mp4'>附件4：宣传片.mp4</a>"
                    "<a href='/download.jsp?id=bin_video'>附件5：无后缀视频流</a>"
                    "<a href='/files/real.pdf'>附件6：文本名单.pdf</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/dept/article/video.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><head><title>校园活动</title></head><body>"
                    "<p>captcha is not an attachment here</p>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/download.jsp?id=cap": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><p>请输入图形验证码后下载附件</p></body></html>".encode("utf-8"),
            ),
            "/files/scanned.pdf": (200, {"Content-Type": "application/pdf"}, empty_pdf),
            "/files/huge.pdf": (200, {"Content-Type": "application/pdf"}, oversized_pdf),
            "/download.jsp?id=bin_video": (
                200,
                {"Content-Type": "video/mp4"},
                b"\x00\x00\x00\x18ftypmp42" * 50,
            ),
            "/files/real.pdf": (200, {"Content-Type": "application/pdf"}, valid_pdf),
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                if key not in routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                st, hd, bd = routes[key]
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(bd)))
                self.end_headers()
                self.wfile.write(bd)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with SafeHttpClient(allowed_hosts=["127.0.0.1"], rate_limit_qps=0) as client:
                with self.assertRaises(UnsupportedContentTypeError):
                    client.fetch(
                        f"http://127.0.0.1:{port}/download.jsp?id=bin_video",
                        skip_non_document_mime=True,
                    )

            # max_depth=2 must reach depth=1 (/dept/list.htm) -> page 2 -> page 3 -> depth=2 article!
            res = scan_urls(
                [f"http://127.0.0.1:{port}/"],
                max_depth=2,
                max_pages=20,
                max_attachments=20,
                max_file_size_mb=0.04,
                rate_limit_qps=0,
            )

            sources = [r.source for r in res.reports]
            self.assertTrue(any("/dept/article/grant.htm" in s for s in sources))
            self.assertTrue(any("/files/real.pdf" in s for s in sources))
            self.assertFalse(any("video.mp4" in s for s in sources))
            self.assertFalse(any("id=bin_video" in s for s in sources))
            self.assertEqual(res.total_unmasked, 1)

            manual = res.manual_review_reports
            reasons = {r.manual_review_reason: r for r in manual}
            self.assertIn("captcha", reasons)
            self.assertIn("empty_pdf", reasons)
            self.assertIn("oversized_doc", reasons)
            self.assertIn("/dept/article/grant.htm", reasons["captcha"].referrer)
            self.assertIn("/dept/article/grant.htm", reasons["empty_pdf"].referrer)
            self.assertIn("/dept/article/grant.htm", reasons["oversized_doc"].referrer)
            self.assertIn("MB", reasons["oversized_doc"].error)

            # Ordinary page mentioning "captcha" must NOT pollute manual review checklist.
            self.assertFalse(
                any("/dept/article/video.htm" in r.source for r in manual)
            )

            term = format_terminal_summary(res)
            md = render_markdown_report(res)
            js = render_json_report(res)
            self.assertIn("高危待人工核验清单", term)
            self.assertIn("需人工过验证码", md)
            self.assertIn("疑似扫描件PDF", md)
            parsed_json = json.loads(js)
            self.assertEqual(parsed_json["summary"]["manual_review_count"], 3)
            for out in (term, md, js):
                self.assertNotIn(syn_id, out)
        finally:
            server.shutdown()
            server.server_close()

    def test_host_circuit_breaker_and_pause_resume(self) -> None:
        # Bind an unused port and immediately close it so connections fail fast.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()

        syn_id = _make_synthetic_id("61010220000229001")
        request_count = 0
        count_lock = threading.Lock()
        first_fetched = threading.Event()

        class SlowLiveHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                nonlocal request_count
                with count_lock:
                    request_count += 1
                path = urlparse(self.path).path
                if path == "/start":
                    first_fetched.set()
                    body = (
                        f"<html><body>"
                        f"<a href='/p2'>公示二</a>"
                        f"<a href='http://127.0.0.1:{dead_port}/a'>死1</a>"
                        f"<a href='http://127.0.0.1:{dead_port}/b'>死2</a>"
                        f"<a href='http://127.0.0.1:{dead_port}/c'>死3</a>"
                        f"<a href='http://127.0.0.1:{dead_port}/d'>死4</a>"
                        f"<a href='http://127.0.0.1:{dead_port}/e'>死5</a>"
                        f"</body></html>"
                    ).encode("utf-8")
                else:
                    body = f"<html><body><p>身份证: {syn_id}</p></body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowLiveHandler)
        live_port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        try:
            # 1. Verify circuit breaker trips after host_failure_threshold=2.
            res_cb = scan_urls(
                [f"http://127.0.0.1:{live_port}/start"],
                max_depth=1,
                max_pages=20,
                rate_limit_qps=0,
                timeout=1.0,
                host_failure_threshold=2,
                max_workers=1,
            )
            dead_errors = [
                r for r in res_cb.reports if f":{dead_port}/" in r.source and r.error
            ]
            # Threshold=2 means at most 2 failures before the rest of dead host URLs are skipped!
            self.assertEqual(len(dead_errors), 2)
            self.assertTrue(any("熔断" in r.error for r in dead_errors))

            # 2. Verify pause_event suspends progress cleanly until cleared.
            pause_ev = threading.Event()
            pause_ev.set()
            result_box: list[object] = []

            def run_paused() -> None:
                result_box.append(
                    scan_urls(
                        [f"http://127.0.0.1:{live_port}/p2"],
                        max_depth=0,
                        rate_limit_qps=0,
                        pause_event=pause_ev,
                    )
                )

            worker_t = threading.Thread(target=run_paused, daemon=True)
            worker_t.start()
            worker_t.join(timeout=0.35)
            self.assertTrue(worker_t.is_alive())
            pause_ev.clear()
            worker_t.join(timeout=3.0)
            self.assertFalse(worker_t.is_alive())
            self.assertEqual(len(result_box), 1)
            self.assertEqual(result_box[0].total_unmasked, 1)  # type: ignore[attr-defined]

            # 3. Verify SafeHttpClient.set_rate_limit hot-updates QPS cleanly.
            with SafeHttpClient(allowed_hosts=["127.0.0.1"], rate_limit_qps=2.0) as rate_client:
                self.assertAlmostEqual(rate_client.min_interval, 0.5)
                rate_client.set_rate_limit(5.0)
                self.assertAlmostEqual(rate_client.rate_limit_qps, 5.0)
                self.assertAlmostEqual(rate_client.min_interval, 0.2)
                rate_client.set_rate_limit(0.0)
                self.assertEqual(rate_client.min_interval, 0.0)
        finally:
            server.shutdown()
            server.server_close()

    def test_per_host_rate_limit_legacy_office_skip_and_pagination_limit(self) -> None:
        self.assertIn(HTML_PARSER, ("lxml", "html.parser"))

        # 1. Per-host independent rate limiting: host A and host B don't block each other,
        #    while consecutive calls on host A enforce min_interval.
        with SafeHttpClient(allowed_hosts=["a.local", "b.local"], rate_limit_qps=4.0) as client:
            t0 = time.monotonic()
            client._wait_rate_limit("a.local", None)
            client._wait_rate_limit("b.local", None)
            elapsed_cross = time.monotonic() - t0
            self.assertLess(elapsed_cross, 0.15)

            client._wait_rate_limit("a.local", None)
            elapsed_same = time.monotonic() - t0
            self.assertGreaterEqual(elapsed_same, 0.20)

        # 2. Custom max_pagination_pages (limited vs unlimited) + legacy Office skipping.
        syn_id = _make_synthetic_id("61010220000229001")
        routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/list_1.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<a href='/list_2.htm'>下一页</a>"
                    "<a href='/old/legacy.doc'>旧版Word附件</a>"
                    "<a href='/download.jsp?id=olddoc'>无后缀旧Word</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/list_2.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/list_3.htm'>下一页</a></body></html>".encode("utf-8"),
            ),
            "/list_3.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/list_4.htm'>下一页</a></body></html>".encode("utf-8"),
            ),
            "/list_4.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><p>历史身份证：{syn_id}</p></body></html>".encode("utf-8"),
            ),
            "/old/legacy.doc": (200, {"Content-Type": "application/msword"}, b"dummy"),
            "/download.jsp?id=olddoc": (200, {"Content-Type": "application/msword"}, b"dummy"),
        }

        fetched_paths: list[str] = []
        fetch_lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                with fetch_lock:
                    fetched_paths.append(key)
                if key not in routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                st, hd, bd = routes[key]
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(bd)))
                self.end_headers()
                self.wfile.write(bd)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            res_capped = scan_urls(
                [f"http://127.0.0.1:{port}/list_1.htm"],
                max_depth=2,
                max_pages=20,
                max_pagination_pages=2,
                rate_limit_qps=0,
            )
            capped_sources = [r.source for r in res_capped.reports]
            self.assertFalse(any("/list_4.htm" in s for s in capped_sources))
            # Legacy Office links MUST be recorded into manual review instead of silently dropped.
            self.assertNotIn("/old/legacy.doc", fetched_paths)
            legacy_manual = [
                r
                for r in res_capped.manual_review_reports
                if r.manual_review_reason == "legacy_office"
            ]
            self.assertTrue(any("legacy.doc" in r.source for r in legacy_manual))
            self.assertTrue(any("id=olddoc" in r.source for r in legacy_manual))
            self.assertEqual(res_capped.total_unmasked, 0)

            res_unlim = scan_urls(
                [f"http://127.0.0.1:{port}/list_1.htm"],
                max_depth=2,
                max_pages=20,
                max_pagination_pages=0,
                rate_limit_qps=0,
            )
            self.assertTrue(any("/list_4.htm" in r.source for r in res_unlim.reports))
            self.assertEqual(res_unlim.total_unmasked, 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_sudy_pagination_list2_arrow_labels_and_live_host_circuit_breaker(self) -> None:
        syn_id = _make_synthetic_id("11010119990512001")

        # 1. CMS 10-page list (/1001/list.htm -> list2.htm -> ... -> list10.htm)
        #    with '下一页>>' labels must NOT consume depth and must reach /2012/0508/.../page.htm.
        sudy_routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/1001/list.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/1001/list2.htm'>下一页&gt;&gt;</a></body></html>".encode("utf-8"),
            ),
            "/2012/0508/c1001a10001/page.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><p>附件：{syn_id}</p></body></html>".encode("utf-8"),
            ),
        }
        for page_num in range(2, 10):
            sudy_routes[f"/1001/list{page_num}.htm"] = (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><a href='/1001/list{page_num + 1}.htm'>下一页&gt;&gt;</a></body></html>".encode("utf-8"),
            )
        sudy_routes["/1001/list10.htm"] = (
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            (
                "<html><body>"
                "<a href='/2012/0508/c1001a10001/page.htm'>2012年历史公告</a>"
                "</body></html>"
            ).encode("utf-8"),
        )

        class SudyHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path not in sudy_routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                st, hd, bd = sudy_routes[path]
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(bd)))
                self.end_headers()
                self.wfile.write(bd)

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), SudyHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res_unlim = scan_urls(
                [f"http://127.0.0.1:{port}/1001/list.htm"],
                max_depth=1,
                max_pages=0,
                max_pagination_pages=0,
                rate_limit_qps=0,
            )
            self.assertTrue(
                any("/2012/0508/c1001a10001/page.htm" in r.source for r in res_unlim.reports)
            )
            self.assertEqual(res_unlim.total_unmasked, 1)

            res_capped = scan_urls(
                [f"http://127.0.0.1:{port}/1001/list.htm"],
                max_depth=1,
                max_pages=0,
                max_pagination_pages=3,
                rate_limit_qps=0,
            )
            self.assertEqual(res_capped.total_unmasked, 0)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. Live-host protection: after /ok succeeds, 4 transient connection resets
        #    must NOT trip the live host, so /after_fail is still scanned!
        class FlakyLiveHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path.startswith("/fail"):
                    self.close_connection = True
                    return
                if path == "/ok":
                    body = (
                        "<html><body>"
                        "<a href='/fail1'>f1</a><a href='/fail2'>f2</a>"
                        "<a href='/fail3'>f3</a><a href='/fail4'>f4</a>"
                        "<a href='/after_fail'>后续文章</a>"
                        "</body></html>"
                    ).encode("utf-8")
                else:
                    body = f"<html><body><p>身份证: {syn_id}</p></body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        flaky_srv = ThreadingHTTPServer(("127.0.0.1", 0), FlakyLiveHandler)
        flaky_port = flaky_srv.server_address[1]
        flaky_t = threading.Thread(target=flaky_srv.serve_forever, daemon=True)
        flaky_t.start()
        try:
            res_live = scan_urls(
                [f"http://127.0.0.1:{flaky_port}/ok"],
                max_depth=1,
                max_pages=20,
                rate_limit_qps=0,
                host_failure_threshold=2,
                max_workers=2,
            )
            self.assertFalse(any("熔断" in r.error for r in res_live.reports))
            self.assertTrue(any("/after_fail" in r.source for r in res_live.reports))
            self.assertEqual(res_live.total_unmasked, 1)
        finally:
            flaky_srv.shutdown()
            flaky_srv.server_close()

    def test_v14_archive_manual_review_headers_cookies_sha256_path_chain_5xx_and_bulk_masked(
        self,
    ) -> None:
        syn_id1 = _make_synthetic_id("11010119990512001")
        syn_id2 = _make_synthetic_id("31010119980715001")
        dup_txt = f"推免拟录取名单 身份证号 {syn_id1}\n".encode("utf-8")
        bulk_masked_lines = [
            f"6101{idx:02d}********{1000 + idx}" for idx in range(55)
        ]
        bulk_masked_txt = "\n".join(bulk_masked_lines).encode("utf-8")

        captured_att_headers: list[dict[str, str]] = []
        requested_paths: list[str] = []
        lock = threading.Lock()

        routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/": (
                200,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": "JSESSIONID=ruasecbox_session_1; Path=/",
                },
                (
                    "<html><title>信息公开首页</title><body>"
                    "<a href='/tz/list.htm'>助学金公示栏目</a>"
                    "<a href='/bulk.txt'>批量弱脱敏名单</a>"
                    "<a href='/bundle.zip'>材料打包下载</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/tz/list.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><title>资助栏目列表</title><body>"
                    "<a href='/tz/art1.htm'>国家助学金公示</a>"
                    "<a href='/tz/art2.htm'>奖学金二次公示</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/tz/art1.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    f"<html><body><p>正文也有一条 {syn_id2}</p>"
                    "<a href='/files/att_a.txt'>2024助学金名单</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/tz/art2.htm": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><a href='/files/att_b.txt'>同内容重复附件</a></body></html>".encode(
                    "utf-8"
                ),
            ),
            "/files/att_a.txt": (
                200,
                {"Content-Type": "text/plain; charset=utf-8"},
                dup_txt,
            ),
            "/files/att_b.txt": (
                200,
                {"Content-Type": "text/plain; charset=utf-8"},
                dup_txt,
            ),
            "/bulk.txt": (
                200,
                {"Content-Type": "text/plain; charset=utf-8"},
                bulk_masked_txt,
            ),
            "/bundle.zip": (
                200,
                {"Content-Type": "application/zip"},
                b"PK\x03\x04dummyzip",
            ),
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                with lock:
                    requested_paths.append(path)
                    if path.startswith("/files/att_"):
                        captured_att_headers.append(
                            {
                                "ua": self.headers.get("User-Agent", ""),
                                "audit": self.headers.get("X-Audit-By", ""),
                                "cookie": self.headers.get("Cookie", ""),
                                "referer": self.headers.get("Referer", ""),
                            }
                        )
                if path not in routes:
                    self.send_response(404)
                    self.end_headers()
                    return
                st, hd, bd = routes[path]
                self.send_response(st)
                for k, v in hd.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(bd)))
                self.end_headers()
                self.wfile.write(bd)

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        srv_t = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_t.start()
        try:
            res = scan_urls(
                [f"http://127.0.0.1:{port}/"],
                max_depth=3,
                max_pages=20,
                max_attachments=20,
                rate_limit_qps=0,
                max_workers=4,
            )

            # 1. Archive .zip recorded to manual review without downloading
            self.assertNotIn("/bundle.zip", requested_paths)
            self.assertTrue(
                any(
                    r.manual_review_reason == "archive" and "bundle.zip" in r.source
                    for r in res.manual_review_reports
                )
            )

            # 2. Chrome UA + X-Audit-By + shared JSESSIONID Cookie + Referer on attachments
            self.assertEqual(len(captured_att_headers), 2)
            for hdr in captured_att_headers:
                self.assertIn("Chrome/", hdr["ua"])
                self.assertIn("RuaSecBox/", hdr["audit"])
                self.assertIn("JSESSIONID=ruasecbox_session_1", hdr["cookie"])
                self.assertIn("/tz/art", hdr["referer"])

            # 3. SHA-256 attachment dedup: identical att_a.txt & att_b.txt only counted once
            self.assertEqual(res.total_unmasked, 2)
            self.assertEqual(res.unique_unmasked_by_type["id_card"], 2)
            self.assertTrue(any(r.duplicate_of for r in res.reports))

            # 4. Path chain captured on interesting findings + clean url separate from source label
            art_att_reports = [
                r for r in res.reports if "/files/att_" in r.source and r.unmasked_count > 0
            ]
            self.assertEqual(len(art_att_reports), 1)
            self.assertTrue(art_att_reports[0].url.startswith(f"http://127.0.0.1:{port}/files/att_"))
            self.assertNotIn(" [", art_att_reports[0].url)
            self.assertGreaterEqual(len(art_att_reports[0].path_chain), 3)
            self.assertTrue(art_att_reports[0].path_chain[-1].endswith(("/files/att_a.txt", "/files/att_b.txt")))

            # 5. Bulk weak masked (>= 50 unique high-value masked) classified as masked_bulk
            self.assertEqual(res.masked_bulk_sources, 1)
            bulk_report = next(r for r in res.reports if "/bulk.txt" in r.source)
            self.assertEqual(bulk_report.risk_level, "masked_bulk")
            self.assertEqual(bulk_report.unique_masked_count, 55)
            self.assertTrue(bool(res.scanned_at))
            self.assertIn("身份证号", res.enabled_types_display)

            md = render_markdown_report(res, show_masked=False)
            term = format_terminal_summary(res, show_masked=False)
            js = render_json_report(res)
            self.assertIn("批量弱脱敏", md)
            self.assertIn("复现路径", md)
            self.assertIn("本次检测范围", md)
            self.assertIn("扫描时间", md)
            self.assertIn("去重危害量化", term)
            for out in (md, term, js):
                self.assertNotIn(syn_id1, out)
                self.assertNotIn(syn_id2, out)
        finally:
            srv.shutdown()
            srv.server_close()

        # 6. Early-exit 502/503/504 circuit breaker skips remaining URLs on failing backend.
        requested_502: list[str] = []
        lock_502 = threading.Lock()

        class BadGatewayHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                with lock_502:
                    requested_502.append(path)
                if path == "/":
                    links = "".join(
                        f"<a href='/p{i}'>栏目{i}</a>" for i in range(1, 20)
                    )
                    body = f"<html><body>{links}</body></html>".encode("utf-8")
                    self.send_response(200)
                else:
                    body = b"502 Bad Gateway"
                    self.send_response(502)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        bad_srv = ThreadingHTTPServer(("127.0.0.1", 0), BadGatewayHandler)
        bad_port = bad_srv.server_address[1]
        bad_t = threading.Thread(target=bad_srv.serve_forever, daemon=True)
        bad_t.start()
        try:
            res_502 = scan_urls(
                [f"http://127.0.0.1:{bad_port}/"],
                max_depth=1,
                max_pages=25,
                rate_limit_qps=0,
                max_workers=1,
                host_5xx_window=6,
                host_5xx_ratio=0.7,
            )
            self.assertLess(len(requested_502), 15)
            self.assertTrue(any("502/503/504" in r.error for r in res_502.reports))
        finally:
            bad_srv.shutdown()
            bad_srv.server_close()


if __name__ == "__main__":
    unittest.main()
