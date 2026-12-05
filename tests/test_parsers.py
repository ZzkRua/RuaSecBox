"""Unit tests for in-memory multi-format parsers, local scanner, and reporters."""

import io
import json
import tempfile
import unittest
from pathlib import Path

from docx import Document
from openpyxl import Workbook

from ruasecbox.core.reporter import (
    format_terminal_summary,
    render_json_report,
    render_markdown_report,
)
from ruasecbox.modules.leak.parsers import (
    detect_format,
    parse_csv_bytes,
    parse_docx_bytes,
    parse_html_bytes,
    parse_pdf_bytes,
    parse_txt_bytes,
    parse_xlsx_bytes,
)
from ruasecbox.modules.leak.scanner import scan_local_path
from ruasecbox.modules.leak.validators import compute_cn_id_checksum, luhn_checksum_valid


def make_synthetic_id(prefix17: str) -> str:
    return prefix17 + compute_cn_id_checksum(prefix17)


def make_synthetic_luhn(prefix_without_check: str) -> str:
    for digit in "0123456789":
        candidate = prefix_without_check + digit
        if luhn_checksum_valid(candidate):
            return candidate
    raise AssertionError("Failed to build Luhn number")


def make_xlsx_bytes(rows: list[list[object]]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "名单"
    for row in rows:
        ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()
    return buf.getvalue()


def make_docx_bytes(paragraphs: list[str], table_rows: list[list[str]]) -> bytes:
    doc = Document()
    for para in paragraphs:
        doc.add_paragraph(para)
    if table_rows:
        table = doc.add_table(rows=len(table_rows), cols=len(table_rows[0]))
        for r_idx, row in enumerate(table_rows):
            for c_idx, val in enumerate(row):
                table.cell(r_idx, c_idx).text = val
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def make_minimal_pdf_bytes(lines: list[str]) -> bytes:
    stream_lines = ["BT", "/F1 12 Tf", "72 720 Td", "14 TL"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx == 0:
            stream_lines.append(f"({escaped}) Tj")
        else:
            stream_lines.append(f"T* ({escaped}) Tj")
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
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin1"))
    buf.write(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("latin1")
    )
    return buf.getvalue()


class ParserAndScannerTests(unittest.TestCase):
    def test_txt_encodings_and_csv_html_parsers(self) -> None:
        syn_id = make_synthetic_id("11010119990512001")
        gb_bytes = f"身份证号: {syn_id}".encode("gb18030")
        txt_chunks = parse_txt_bytes(gb_bytes)
        self.assertEqual(len(txt_chunks), 1)
        self.assertIn(syn_id, txt_chunks[0].text)

        csv_bytes = f"姓名,银行卡号\n王五,{make_synthetic_luhn('622202001111222')}\n".encode("utf-8")
        csv_chunks = parse_csv_bytes(csv_bytes)
        self.assertEqual(len(csv_chunks), 2)
        self.assertIn("银行卡号", csv_chunks[1].context_hint)

        html_bytes = (
            f"<html><script>var x='{syn_id}';</script>"
            f"<body><p>公示正文</p>"
            f"<table><tr><th>姓名</th><th>身份证</th></tr>"
            f"<tr><td>赵六</td><td>{syn_id}</td></tr></table></body></html>"
        ).encode("utf-8")
        html_chunks = parse_html_bytes(html_bytes)
        locations = [c.location for c in html_chunks]
        self.assertTrue(any("网页表格" in loc for loc in locations))
        self.assertTrue(any("网页正文" in loc for loc in locations))
        body_texts = [c.text for c in html_chunks if "网页正文" in c.location]
        self.assertFalse(any(syn_id in text for text in body_texts))

    def test_office_and_pdf_parsers_plus_magic_bytes(self) -> None:
        syn_id = make_synthetic_id("61010220000229001")
        syn_card = make_synthetic_luhn("622202001111222")
        xlsx_bytes = make_xlsx_bytes([["姓名", "手机号", "银行卡号"], ["测试", 13812345678.0, syn_card]])
        docx_bytes = make_docx_bytes(
            [f"联系人手机 13912345678"],
            [["姓名", "身份证号"], ["甲", syn_id]],
        )
        pdf_bytes = make_minimal_pdf_bytes([f"ID {syn_id}", "Tel 13812345678"])

        self.assertEqual(detect_format(xlsx_bytes, filename="download.jsp?id=1"), "xlsx")
        self.assertEqual(detect_format(docx_bytes, filename="download.jsp?id=2"), "docx")
        self.assertEqual(detect_format(pdf_bytes, filename="download.jsp?id=3"), "pdf")

        xlsx_chunks = parse_xlsx_bytes(xlsx_bytes)
        self.assertTrue(any("13812345678" in c.text and ".0" not in c.text for c in xlsx_chunks))

        docx_chunks = parse_docx_bytes(docx_bytes)
        self.assertTrue(any("段落" in c.location for c in docx_chunks))
        self.assertTrue(any("表格" in c.location for c in docx_chunks))

        pdf_chunks = parse_pdf_bytes(pdf_bytes)
        self.assertEqual(len(pdf_chunks), 1)
        self.assertIn(syn_id, pdf_chunks[0].text)

    def test_scan_local_directory_and_reporters_zero_plaintext(self) -> None:
        syn_id = make_synthetic_id("31010119980715001")
        syn_phone = "13912345678"
        syn_card = make_synthetic_luhn("622202001111222")

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "notice.txt").write_text(
                f"身份证号 {syn_id}\n联系电话 {syn_phone}\n",
                encoding="utf-8",
            )
            (root / "masked.csv").write_text(
                "姓名,身份证\n李四,610102********1234\n",
                encoding="utf-8",
            )
            (root / "grant.xlsx").write_bytes(
                make_xlsx_bytes([["姓名", "银行卡号"], ["张三", syn_card]])
            )
            (root / "attachment_no_ext").write_bytes(
                make_minimal_pdf_bytes([f"ID {syn_id}"])
            )

            result = scan_local_path(root)
            self.assertEqual(result.total_sources, 4)
            self.assertEqual(result.high_risk_sources, 3)
            self.assertEqual(result.safe_masked_sources, 1)
            self.assertEqual(result.total_unmasked, 4)
            self.assertEqual(result.total_masked, 1)

            term = format_terminal_summary(result)
            md = render_markdown_report(result, show_masked=True)
            js = render_json_report(result)

            for rendered in (term, md, js):
                self.assertNotIn(syn_id, rendered)
                self.assertNotIn(syn_phone, rendered)
                self.assertNotIn(syn_card, rendered)

            parsed_json = json.loads(js)
            self.assertEqual(parsed_json["summary"]["total_unmasked"], 4)
            self.assertEqual(parsed_json["summary"]["total_masked"], 1)


if __name__ == "__main__":
    unittest.main()
