"""Unit tests for the top-level CLI and ``leak`` subcommands."""

import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from werkzeug.serving import ThreadedWSGIServer

from ruasecbox import __version__
from ruasecbox.cli import main
from ruasecbox.modules.leak.validators import compute_cn_id_checksum


class CliTests(unittest.TestCase):
    def test_busy_web_port_does_not_open_existing_service(self) -> None:
        # Match the previous launcher's socket options, including Windows reuse.
        with ThreadedWSGIServer("127.0.0.1", 0, None) as existing:
            port = str(existing.server_port)
            output = io.StringIO()
            with (
                patch("ruasecbox.web.create_app"),
                patch.object(ThreadedWSGIServer, "serve_forever") as serve,
                patch("ruasecbox.cli.threading.Thread") as browser_thread,
                redirect_stdout(output),
                redirect_stderr(output),
            ):
                code = main(["web", "--port", port])
            self.assertEqual(code, 1)
            self.assertIn(port, output.getvalue())
            self.assertNotIn("工具箱已启动", output.getvalue())
            serve.assert_not_called()
            browser_thread.assert_not_called()

    def test_web_uses_bound_port_for_browser(self) -> None:
        with (
            patch("ruasecbox.web.create_app"),
            patch.object(ThreadedWSGIServer, "serve_forever", autospec=True) as serve,
            patch("ruasecbox.cli.threading.Thread") as browser_thread,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(main(["web", "--port", "0"]), 0)
        port = serve.call_args.args[0].server_port
        self.assertGreater(port, 0)
        url = f"http://127.0.0.1:{port}"
        self.assertIn(url, output.getvalue())
        self.assertEqual(browser_thread.call_args.kwargs["args"], (url,))
        browser_thread.return_value.start.assert_called_once()

    def test_version_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"ruasecbox {__version__}", buf.getvalue())

    def test_leak_check_unmasked_id_never_prints_plaintext(self) -> None:
        prefix17 = "11010119990512001"
        synthetic_id = prefix17 + compute_cn_id_checksum(prefix17)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["leak", "check", synthetic_id])
        output = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("原文未脱敏", output)
        self.assertIn(f"1101**********{synthetic_id[-4:]}", output)
        self.assertNotIn(synthetic_id, output)
        self.assertNotIn("19990512", output)

    def test_leak_check_masked_id_and_non_match(self) -> None:
        buf_masked = io.StringIO()
        with redirect_stdout(buf_masked):
            code_masked = main(["leak", "check", "610102********1234"])
        self.assertEqual(code_masked, 0)
        self.assertIn("原文已脱敏", buf_masked.getvalue())
        self.assertIn("6101**********1234", buf_masked.getvalue())

        buf_none = io.StringIO()
        with redirect_stdout(buf_none):
            code_none = main(["leak", "check", "hello-world"])
        self.assertEqual(code_none, 0)
        self.assertIn("未命中", buf_none.getvalue())

    def test_leak_local_text_json_and_markdown_output(self) -> None:
        prefix17 = "11010119990512001"
        synthetic_id = prefix17 + compute_cn_id_checksum(prefix17)
        synthetic_phone = "13912345678"

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sample = root / "public_list.txt"
            sample.write_text(
                f"身份证号 {synthetic_id} 联系电话 {synthetic_phone}\n",
                encoding="utf-8",
            )

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                code_text = main(["leak", "local", str(root)])
            self.assertEqual(code_text, 0)
            out_text = buf_text.getvalue()
            self.assertIn("高危", out_text)
            self.assertIn("原文未脱敏", out_text)
            self.assertNotIn(synthetic_id, out_text)
            self.assertNotIn(synthetic_phone, out_text)

            for fmt in ("text", "json", "markdown"):
                with self.subTest(fmt=fmt), redirect_stdout(io.StringIO()) as output:
                    code = main(["leak", "local", str(sample), "--types", "id_card", "--format", fmt])
                    self.assertEqual(code, 0)
                    self.assertNotIn(synthetic_phone, output.getvalue())
                    self.assertIn("139****5678", output.getvalue())

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code_json = main(["leak", "local", str(sample), "--format", "json"])
            self.assertEqual(code_json, 0)
            out_json = buf_json.getvalue()
            self.assertNotIn(synthetic_id, out_json)
            self.assertNotIn(synthetic_phone, out_json)
            parsed = json.loads(out_json)
            self.assertEqual(parsed["summary"]["total_unmasked"], 2)

            md_path = root / "out" / "report.md"
            buf_md = io.StringIO()
            with redirect_stdout(buf_md):
                code_md = main(
                    [
                        "leak",
                        "local",
                        str(sample),
                        "--format",
                        "markdown",
                        "--output",
                        str(md_path),
                    ]
                )
            self.assertEqual(code_md, 0)
            md_content = md_path.read_text(encoding="utf-8")
            self.assertIn("# RuaSecBox 敏感信息泄露审计报告", md_content)
            self.assertNotIn(synthetic_id, md_content)
            self.assertNotIn(synthetic_phone, md_content)

    def test_leak_url_localhost_and_missing_args(self) -> None:
        buf_err = io.StringIO()
        with redirect_stderr(buf_err):
            missing_code = main(["leak", "url"])
        self.assertEqual(missing_code, 2)

        prefix17 = "61010220000229001"
        synthetic_id = prefix17 + compute_cn_id_checksum(prefix17)
        html_body = f"<html><body><p>身份证号 {synthetic_id}</p></body></html>".encode(
            "utf-8"
        )

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_body)))
                self.end_headers()
                self.wfile.write(html_body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code = main(
                    [
                        "leak",
                        "url",
                        f"http://127.0.0.1:{port}/notice",
                        "--qps",
                        "0",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            out = buf_json.getvalue()
            self.assertNotIn(synthetic_id, out)
            parsed = json.loads(out)
            self.assertEqual(parsed["summary"]["total_unmasked"], 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
