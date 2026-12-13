"""Unit tests for the RuaSecBox Flask Web toolbox and leak tool endpoints."""

import io
import json
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from openpyxl import Workbook

from ruasecbox.modules.leak.validators import compute_cn_id_checksum, luhn_checksum_valid
from ruasecbox.web import create_app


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


def _extract_csrf_token(html: str) -> str:
    match = re.search(
        r'<meta\s+name="csrf-token"\s+content="([^"]+)"',
        html,
    )
    if not match:
        raise AssertionError("CSRF meta tag not found in HTML")
    return match.group(1)


class WebAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
        self.client = self.app.test_client()

    def _get_csrf(self) -> str:
        resp = self.client.get("/tools/leak/")
        self.assertEqual(resp.status_code, 200)
        return _extract_csrf_token(resp.get_data(as_text=True))

    def test_home_and_leak_pages_headers_and_csp(self) -> None:
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 200)
        home_html = home_resp.get_data(as_text=True)
        self.assertIn("敏感信息泄露审计", home_html)
        self.assertIn("style.css", home_html)
        self.assertEqual(home_resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(home_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("script-src 'self'", home_resp.headers.get("Content-Security-Policy", ""))

        leak_resp = self.client.get("/tools/leak/")
        self.assertEqual(leak_resp.status_code, 200)
        leak_html = leak_resp.get_data(as_text=True)
        self.assertIn("leak.js", leak_html)
        self.assertIn("csrf-token", leak_html)
        self.assertIn("授权域名自动发现与扫描", leak_html)
        self.assertIn("本地文件 / 目录扫描", leak_html)
        self.assertIn("help-tip", leak_html)
        self.assertIn("data-tip=", leak_html)
        self.assertIn('max="5000"', leak_html)
        self.assertIn("不占层数", leak_html)
        self.assertIn('value="id_card" checked', leak_html)
        self.assertIn('value="bank_card" checked', leak_html)
        self.assertIn('value="phone">', leak_html)
        self.assertIn("attachment-diag-text", leak_html)
        self.assertIn("url-pause-btn", leak_html)
        self.assertIn("url-max-pagination", leak_html)
        self.assertIn("终止扫描", leak_html)
        self.assertIn("manual-review-section", leak_html)
        self.assertIn("result-tab-unmasked", leak_html)
        self.assertIn("result-tab-masked", leak_html)
        self.assertIn("result-tab-review", leak_html)
        self.assertIn("result-tab-errors", leak_html)
        self.assertIn("error-reports-section", leak_html)
        self.assertIn("review-filter-btn", leak_html)
        self.assertIn("error-filter-btn", leak_html)
        self.assertIn('data-review-filter="legacy_office"', leak_html)
        self.assertIn('data-review-filter="archive"', leak_html)
        self.assertIn("unique-quant-text", leak_html)
        self.assertIn("history-bar", leak_html)
        self.assertIn("history-job-select", leak_html)
        self.assertIn("history-clear-btn", leak_html)
        self.assertIn("scan-scope-text", leak_html)
        self.assertIn('data-unmasked-filter="id_card"', leak_html)
        self.assertIn('data-unmasked-filter="bank_card"', leak_html)
        self.assertIn('data-unmasked-filter="phone"', leak_html)
        self.assertIn("toggle-expand-unmasked", leak_html)
        self.assertIn('max="10"', leak_html)
        self.assertNotIn("单条快速核验", leak_html)
        self.assertNotIn('style="', home_html)
        self.assertNotIn('style="', leak_html)
        self.assertNotIn("<script>", leak_html)

    def test_csrf_protection_and_api_check(self) -> None:
        syn_id = _make_synthetic_id("11010119990512001")
        blocked = self.client.post("/tools/leak/api/check", json={"value": syn_id})
        self.assertEqual(blocked.status_code, 403)

        csrf = self._get_csrf()
        resp = self.client.post(
            "/tools/leak/api/check",
            json={"value": syn_id},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertNotIn(syn_id, body)
        self.assertNotIn("19990512", body)
        data = json.loads(body)
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["mask_label"], "原文未脱敏")

    def test_multipart_upload_scan_and_exports_zero_plaintext(self) -> None:
        csrf = self._get_csrf()
        syn_id = _make_synthetic_id("61010220000229001")
        syn_card = _make_synthetic_luhn("622202001111222")
        xlsx_bytes = _make_xlsx_bytes([["姓名", "身份证号", "银行卡号"], ["甲", syn_id, syn_card]])
        csv_bytes = "姓名,身份证号\n乙,610102********1234\n".encode("utf-8")

        resp = self.client.post(
            "/tools/leak/api/scan-local",
            data={
                "max_size_mb": "10",
                "files": [
                    (io.BytesIO(xlsx_bytes), "grant.xlsx"),
                    (io.BytesIO(csv_bytes), "safe.csv"),
                ],
            },
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertNotIn(syn_id, body)
        self.assertNotIn(syn_card, body)

        payload = json.loads(body)
        self.assertEqual(payload["status"], "done")
        self.assertEqual(payload["result"]["summary"]["total_unmasked"], 2)
        self.assertEqual(payload["result"]["summary"]["total_masked"], 1)

        job_id = payload["job_id"]
        md_resp = self.client.get(f"/tools/leak/api/jobs/{job_id}/export?format=markdown")
        self.assertEqual(md_resp.status_code, 200)
        md_text = md_resp.get_data(as_text=True)
        self.assertIn("# RuaSecBox", md_text)
        self.assertNotIn(syn_id, md_text)
        self.assertNotIn(syn_card, md_text)

        js_resp = self.client.get(f"/tools/leak/api/jobs/{job_id}/export?format=json")
        self.assertEqual(js_resp.status_code, 200)
        js_text = js_resp.get_data(as_text=True)
        self.assertNotIn(syn_id, js_text)
        self.assertNotIn(syn_card, js_text)

    def test_local_path_scan_endpoint(self) -> None:
        csrf = self._get_csrf()
        syn_phone = "13912345678"
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "contact.txt"
            sample.write_text(f"联系电话: {syn_phone}\n", encoding="utf-8")

            resp = self.client.post(
                "/tools/leak/api/scan-local",
                json={"path": tmpdir, "max_size_mb": 10},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(resp.status_code, 200)
            text = resp.get_data(as_text=True)
            self.assertNotIn(syn_phone, text)
            data = json.loads(text)
            self.assertEqual(data["result"]["summary"]["total_unmasked"], 1)

    def test_async_url_scan_polling_and_export(self) -> None:
        syn_id = _make_synthetic_id("31010119980715001")
        xlsx_bytes = _make_xlsx_bytes([["姓名", "身份证号"], ["测试", syn_id]])
        syn_phone = "13912345678"
        html_bytes = (
            f"<html><body><p>联系电话：{syn_phone} 已脱敏示例：610102********1234</p>"
            "<a href='/clean.html'>普通页面</a>"
            "<a href='/download.jsp?id=1'>附件下载</a></body></html>"
        ).encode("utf-8")

        routes = {
            "/notice": (200, {"Content-Type": "text/html; charset=utf-8"}, html_bytes),
            "/clean.html": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                b"<html><body><p>no pii here</p></body></html>",
            ),
            "/download.jsp?id=1": (
                200,
                {
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="list.xlsx"',
                },
                xlsx_bytes,
            ),
        }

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
                for h_k, h_v in headers.items():
                    self.send_header(h_k, h_v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            csrf = self._get_csrf()
            start_resp = self.client.post(
                "/tools/leak/api/scan-url",
                json={
                    "urls": f"127.0.0.1:{port}/notice",
                    "depth": 1,
                    "max_pages": 0,
                    "max_pagination_pages": 10,
                    "qps": 0,
                    "use_sitemap": False,
                    "enabled_types": ["id_card", "bank_card"],
                },
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(start_resp.status_code, 202)
            job_id = json.loads(start_resp.get_data(as_text=True))["job_id"]

            deadline = time.monotonic() + 5.0
            snapshot = None
            while time.monotonic() < deadline:
                poll_resp = self.client.get(f"/tools/leak/api/jobs/{job_id}")
                self.assertEqual(poll_resp.status_code, 200)
                snapshot = json.loads(poll_resp.get_data(as_text=True))
                if snapshot["status"] != "running":
                    break
                time.sleep(0.05)

            self.assertIsNotNone(snapshot)
            assert snapshot is not None
            self.assertEqual(snapshot["status"], "done")
            self.assertEqual(snapshot["result"]["summary"]["total_sources"], 3)
            self.assertEqual(snapshot["result"]["summary"]["attachment_sources"], 1)
            self.assertEqual(snapshot["result"]["summary"]["empty_pdf_sources"], 0)
            self.assertEqual(snapshot["result"]["summary"]["total_unmasked"], 1)
            self.assertEqual(snapshot["result"]["summary"]["total_masked"], 1)
            self.assertEqual(
                snapshot["result"]["summary"]["unique_unmasked_by_type"]["id_card"], 1
            )
            self.assertEqual(
                snapshot["result"]["summary"]["unmasked_attachment_sources"], 1
            )
            self.assertEqual(snapshot["result"]["summary"]["masked_bulk_sources"], 0)
            att_rep = next(
                r for r in snapshot["result"]["reports"] if "/download.jsp" in r["source"]
            )
            self.assertEqual(att_rep["status_code"], 200)
            self.assertTrue(att_rep["url"].endswith("/download.jsp?id=1"))
            self.assertNotIn(" [", att_rep["url"])
            self.assertGreaterEqual(len(att_rep["path_chain"]), 2)
            self.assertIn("未检测：手机号", snapshot["result"]["summary"]["enabled_types_display"])
            # Compact polling omits zero-hit clean pages from snapshot["result"]["reports"].
            self.assertFalse(
                any("/clean.html" in r["source"] for r in snapshot["result"]["reports"])
            )
            self.assertNotIn(syn_id, json.dumps(snapshot, ensure_ascii=False))

            export_resp = self.client.get(
                f"/tools/leak/api/jobs/{job_id}/export?format=json"
            )
            self.assertEqual(export_resp.status_code, 200)
            self.assertNotIn(syn_id, export_resp.get_data(as_text=True))
        finally:
            server.shutdown()
            server.server_close()

    def test_job_pause_resume_and_cancel_while_paused(self) -> None:
        syn_id = _make_synthetic_id("31010119980715001")
        page1_served = threading.Event()
        release_page2 = threading.Event()

        routes = {
            "/start": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<a href='/p2'>公示一</a>"
                    "<a href='/p3'>公示二</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "/p2": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                f"<html><body><p>身份证：{syn_id}</p></body></html>".encode("utf-8"),
            ),
            "/p3": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body><a href='/cap.jsp'>奖学金名单下载</a></body></html>"
                ).encode("utf-8"),
            ),
            "/cap.jsp": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                "<html><body><p>请输入图形验证码</p></body></html>".encode("utf-8"),
            ),
        }

        class ControlledHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/start":
                    page1_served.set()
                elif path in ("/p2", "/p3"):
                    release_page2.wait(timeout=3.0)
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

        server = ThreadingHTTPServer(("127.0.0.1", 0), ControlledHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            csrf = self._get_csrf()
            start_resp = self.client.post(
                "/tools/leak/api/scan-url",
                json={
                    "urls": f"http://127.0.0.1:{port}/start",
                    "depth": 2,
                    "max_pages": 10,
                    "qps": 0,
                    "use_sitemap": False,
                },
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(start_resp.status_code, 202)
            job_id = json.loads(start_resp.get_data(as_text=True))["job_id"]
            self.assertTrue(page1_served.wait(timeout=3.0))

            pause_resp = self.client.post(
                f"/tools/leak/api/jobs/{job_id}/pause",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(pause_resp.status_code, 200)
            self.assertEqual(json.loads(pause_resp.get_data(as_text=True))["status"], "paused")

            release_page2.set()
            resume_resp = self.client.post(
                f"/tools/leak/api/jobs/{job_id}/resume",
                json={"qps": 20},
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(resume_resp.status_code, 200)
            resume_data = json.loads(resume_resp.get_data(as_text=True))
            self.assertEqual(resume_data["status"], "running")
            self.assertEqual(resume_data["qps"], 10.0)

            deadline = time.monotonic() + 5.0
            snap = None
            while time.monotonic() < deadline:
                poll_resp = self.client.get(f"/tools/leak/api/jobs/{job_id}")
                snap = json.loads(poll_resp.get_data(as_text=True))
                if snap["status"] == "done":
                    break
                time.sleep(0.05)

            assert snap is not None
            self.assertEqual(snap["status"], "done")
            self.assertEqual(snap["qps"], 10.0)
            self.assertEqual(snap["result"]["summary"]["total_unmasked"], 1)
            self.assertEqual(snap["result"]["summary"]["manual_review_count"], 1)
            self.assertTrue(
                any(r["manual_review_reason"] == "captcha" for r in snap["result"]["reports"])
            )

            # Pausing a completed job returns 409 conflict.
            bad_pause = self.client.post(
                f"/tools/leak/api/jobs/{job_id}/pause",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(bad_pause.status_code, 409)

            # Also verify cancelling a paused job terminates cleanly.
            release_page2.clear()
            page1_served.clear()
            start2 = self.client.post(
                "/tools/leak/api/scan-url",
                json={
                    "urls": f"http://127.0.0.1:{port}/start",
                    "depth": 1,
                    "max_pages": 10,
                    "qps": 0,
                    "use_sitemap": False,
                },
                headers={"X-CSRF-Token": csrf},
            )
            job2_id = json.loads(start2.get_data(as_text=True))["job_id"]
            self.assertTrue(page1_served.wait(timeout=3.0))
            self.client.post(f"/tools/leak/api/jobs/{job2_id}/pause", headers={"X-CSRF-Token": csrf})
            cancel_resp = self.client.post(
                f"/tools/leak/api/jobs/{job2_id}/cancel",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(cancel_resp.status_code, 200)
            release_page2.set()

            deadline2 = time.monotonic() + 5.0
            snap2 = None
            while time.monotonic() < deadline2:
                poll2 = self.client.get(f"/tools/leak/api/jobs/{job2_id}")
                snap2 = json.loads(poll2.get_data(as_text=True))
                if snap2["status"] == "cancelled":
                    break
                time.sleep(0.05)
            assert snap2 is not None
            self.assertEqual(snap2["status"], "cancelled")
        finally:
            release_page2.set()
            server.shutdown()
            server.server_close()

    def test_persisted_job_history_across_restarts_and_clear(self) -> None:
        syn_id1 = _make_synthetic_id("11010119990512001")
        syn_id2 = _make_synthetic_id("61010220000229001")
        syn_phone = "13912345678"
        with tempfile.TemporaryDirectory() as storage_dir:
            app1 = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "persist-test",
                    "JOBS_STORAGE_DIR": storage_dir,
                }
            )
            client1 = app1.test_client()
            csrf1 = _extract_csrf_token(client1.get("/tools/leak/").get_data(as_text=True))

            # Scan #1
            resp1 = client1.post(
                "/tools/leak/api/scan-local",
                data={
                    "max_size_mb": "10",
                    "enabled_types": "id_card",
                    "files": [
                        (
                            io.BytesIO(f"身份证号 {syn_id1} 手机号 {syn_phone}\n".encode("utf-8")),
                            "first.txt",
                        )
                    ],
                },
                content_type="multipart/form-data",
                headers={"X-CSRF-Token": csrf1},
            )
            self.assertEqual(resp1.status_code, 200)
            self.assertNotIn(syn_phone, resp1.get_data(as_text=True))
            job1 = json.loads(resp1.get_data(as_text=True))["job_id"]

            # Scan #2 must NOT overwrite Scan #1 in history
            resp2 = client1.post(
                "/tools/leak/api/scan-local",
                data={
                    "max_size_mb": "10",
                    "enabled_types": "id_card,bank_card",
                    "files": [
                        (
                            io.BytesIO(f"身份证号 {syn_id2}\n".encode("utf-8")),
                            "second.txt",
                        )
                    ],
                },
                content_type="multipart/form-data",
                headers={"X-CSRF-Token": csrf1},
            )
            self.assertEqual(resp2.status_code, 200)
            job2 = json.loads(resp2.get_data(as_text=True))["job_id"]

            list_resp1 = client1.get("/tools/leak/api/jobs")
            self.assertEqual(list_resp1.status_code, 200)
            jobs1 = json.loads(list_resp1.get_data(as_text=True))["jobs"]
            self.assertEqual([j["job_id"] for j in jobs1], [job2, job1])

            # Ensure persisted files on disk contain zero plaintext PII
            disk_files = list(Path(storage_dir).glob("*.json"))
            self.assertEqual(len(disk_files), 2)
            for disk_file in disk_files:
                raw_disk = disk_file.read_text(encoding="utf-8")
                self.assertNotIn(syn_id1, raw_disk)
                self.assertNotIn(syn_id2, raw_disk)
                self.assertNotIn(syn_phone, raw_disk)

            # Simulate full server restart with a fresh Flask app pointing at same storage_dir
            app2 = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "persist-test-2",
                    "JOBS_STORAGE_DIR": storage_dir,
                }
            )
            client2 = app2.test_client()
            list_resp2 = client2.get("/tools/leak/api/jobs")
            self.assertEqual(list_resp2.status_code, 200)
            jobs2 = json.loads(list_resp2.get_data(as_text=True))["jobs"]
            self.assertEqual(len(jobs2), 2)

            # Retrieve & export Scan #1 after restart
            detail1 = client2.get(f"/tools/leak/api/jobs/{job1}")
            self.assertEqual(detail1.status_code, 200)
            detail1_data = json.loads(detail1.get_data(as_text=True))
            self.assertEqual(detail1_data["result"]["summary"]["total_unmasked"], 1)
            self.assertIn(
                "未检测", detail1_data["result"]["summary"]["enabled_types_display"]
            )

            md1 = client2.get(f"/tools/leak/api/jobs/{job1}/export?format=markdown")
            self.assertEqual(md1.status_code, 200)
            md1_text = md1.get_data(as_text=True)
            self.assertIn("本次检测范围", md1_text)
            self.assertNotIn(syn_id1, md1_text)
            self.assertNotIn(syn_phone, md1_text)
            self.assertIn("139****5678", md1_text)

            # Clear history deletes both in-memory entries and disk JSON files
            csrf2 = _extract_csrf_token(client2.get("/tools/leak/").get_data(as_text=True))
            clear_resp = client2.post(
                "/tools/leak/api/jobs/clear",
                headers={"X-CSRF-Token": csrf2},
            )
            self.assertEqual(clear_resp.status_code, 200)
            self.assertEqual(json.loads(clear_resp.get_data(as_text=True))["cleared"], 2)
            self.assertEqual(list(Path(storage_dir).glob("*.json")), [])
            jobs_after = json.loads(
                client2.get("/tools/leak/api/jobs").get_data(as_text=True)
            )["jobs"]
            self.assertEqual(jobs_after, [])


if __name__ == "__main__":
    unittest.main()
