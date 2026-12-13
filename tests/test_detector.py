"""Unit tests for context-aware detector and cross-redacted snippets."""

import unittest

from ruasecbox.core.models import Confidence, FindingType, MaskStatus
from ruasecbox.modules.leak.detector import TextChunk, detect_chunks, detect_in_text
from ruasecbox.modules.leak.validators import compute_cn_id_checksum, luhn_checksum_valid


def make_synthetic_id(prefix17: str) -> str:
    return prefix17 + compute_cn_id_checksum(prefix17)


def make_synthetic_luhn(prefix_without_check: str) -> str:
    for digit in "0123456789":
        candidate = prefix_without_check + digit
        if luhn_checksum_valid(candidate):
            return candidate
    raise AssertionError("Failed to build Luhn number")


class DetectorTests(unittest.TestCase):
    def test_cross_redacted_snippets_never_expose_neighbor_pii(self) -> None:
        syn_id = make_synthetic_id("11010119990512001")
        syn_phone = "13912345678"
        line = f"某高校2026年受助名单公示中，张三同学 身份证号 {syn_id} 与其家长 联系电话 {syn_phone} 同时出现在同一行记录里"

        findings = detect_in_text(line, source="demo.txt", location="第 1 行")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].finding_type, FindingType.ID_CARD)
        self.assertEqual(findings[1].finding_type, FindingType.PHONE)

        self.assertIn("1101**********", findings[0].snippet)
        self.assertIn("2026年受助名单公示中", findings[0].snippet)
        self.assertIn("139****5678", findings[1].snippet)
        for item in findings:
            self.assertNotIn(syn_id, item.snippet)
            self.assertNotIn(syn_phone, item.snippet)
            self.assertNotIn("19990512", item.snippet)

    def test_type_filter_only_changes_reported_findings(self) -> None:
        syn_id = make_synthetic_id("11010119990512001")
        syn_phone = "13912345678"
        card = make_synthetic_luhn("622202001111222")
        spaced_card = " ".join(card[i:i + 4] for i in range(0, len(card), 4))
        line = f"身份证号 {syn_id} 银行卡号 {spaced_card} 手机号 {syn_phone}"
        expected = (
            f"身份证号 1101**********{syn_id[-4:]} "
            f"银行卡号 6222********{card[-4:]} 手机号 139****5678"
        )

        for selected in (FindingType.ID_CARD, FindingType.PHONE, FindingType.BANK_CARD):
            with self.subTest(selected=selected):
                hits = detect_in_text(
                    line, source="mix.txt", location="第 1 行", enabled_types=[selected]
                )
                self.assertEqual([hit.finding_type for hit in hits], [selected])
                self.assertEqual(hits[0].snippet, expected)

    def test_snippet_offsets_follow_shortened_card(self) -> None:
        card = make_synthetic_luhn("622202001111222")
        spaced_card = " ".join(card[i:i + 4] for i in range(0, len(card), 4))
        line = f"银行卡号 {spaced_card} {'甲' * 65} 手机号 13912345678{'乙' * 65}"
        hits = detect_in_text(
            line, source="mix.txt", location="第 1 行", enabled_types=[FindingType.PHONE]
        )
        # 银行卡打码后去掉了三个空格，手机号的上下文仍应左右各取 60 个字符。
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].snippet, "甲" * 55 + " 手机号 139****5678" + "乙" * 60)

    def test_bank_card_context_gating(self) -> None:
        syn_card = make_synthetic_luhn("622202001111222")

        no_ctx = detect_in_text(
            f"订单流水号 {syn_card}",
            source="orders.txt",
            location="第 1 行",
        )
        self.assertEqual(no_ctx, [])

        with_ctx = detect_in_text(
            f"奖学金发放银行卡号: {syn_card}",
            source="grant.txt",
            location="第 1 行",
        )
        self.assertEqual(len(with_ctx), 1)
        self.assertEqual(with_ctx[0].finding_type, FindingType.BANK_CARD)
        self.assertEqual(with_ctx[0].mask_status, MaskStatus.UNMASKED)
        self.assertEqual(with_ctx[0].confidence, Confidence.HIGH)
        self.assertEqual(with_ctx[0].redacted_value, f"6222********{syn_card[-4:]}")

        with_header_hint = detect_in_text(
            f"李四 | {syn_card}",
            source="grant.xlsx",
            location="Sheet1:第 2 行",
            context_hint="姓名 | 银行卡号",
        )
        self.assertEqual(len(with_header_hint), 1)
        self.assertEqual(with_header_hint[0].finding_type, FindingType.BANK_CARD)

    def test_phone_negative_context_and_positive_context(self) -> None:
        syn_phone = "13823456789"
        suppressed = detect_in_text(
            f"学号: {syn_phone}",
            source="stu.txt",
            location="第 1 行",
        )
        self.assertEqual(suppressed, [])

        accepted = detect_in_text(
            f"联系电话: {syn_phone}",
            source="stu.txt",
            location="第 2 行",
        )
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0].confidence, Confidence.HIGH)

    def test_office_phone_suppression_and_enabled_types_filter(self) -> None:
        syn_id = make_synthetic_id("11010119990512001")
        syn_phone = "13823456789"
        for hotline_text in (
            f"监督电话：{syn_phone}",
            f"招生电话：{syn_phone}",
            f"如有异议：{syn_phone}",
            f"考生号：{syn_phone}",
            f"准考证号 {syn_phone}",
        ):
            self.assertEqual(
                detect_in_text(hotline_text, source="notice.html", location="正文"),
                [],
            )

        # Notice boilerplate "公示期5个工作日" must NOT suppress a student phone 20+ chars later.
        notice_student_line = (
            f"公示期为5个工作日，现将助学金拟受助学生张某 {syn_phone} 进行公示"
        )
        notice_hits = detect_in_text(
            notice_student_line,
            source="notice.docx",
            location="第 3 段",
        )
        self.assertEqual(len(notice_hits), 1)
        self.assertEqual(notice_hits[0].finding_type, FindingType.PHONE)

        roster_row = detect_in_text(
            f"王五 | {syn_phone}",
            source="roster.xlsx",
            location="Sheet1:第 2 行",
            context_hint="姓名 | 手机号",
        )
        self.assertEqual(len(roster_row), 1)
        self.assertEqual(roster_row[0].finding_type, FindingType.PHONE)

        filtered = detect_in_text(
            f"身份证号 {syn_id} 联系电话 {syn_phone}",
            source="mix.txt",
            location="第 1 行",
            enabled_types=[FindingType.ID_CARD, FindingType.BANK_CARD],
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].finding_type, FindingType.ID_CARD)
        self.assertNotIn(syn_phone, filtered[0].snippet)

    def test_combo_promotion_and_62_masked_disambiguation(self) -> None:
        syn_id = make_synthetic_id("61010220000229001")
        syn_phone = "13987654321"
        chunks = [
            TextChunk(text=f"身份证: {syn_id}", location="第 1 行"),
            TextChunk(text=f"李某 {syn_phone}", location="第 2 行"),
            TextChunk(text="开户行银行卡号 6222********1234", location="第 3 行"),
            TextChunk(text="身份证号 6201**********1234", location="第 4 行"),
        ]
        findings = detect_chunks(chunks, source="combo.txt")
        self.assertEqual(len(findings), 4)

        phone_finding = findings[1]
        self.assertEqual(phone_finding.finding_type, FindingType.PHONE)
        self.assertEqual(phone_finding.confidence, Confidence.HIGH)
        self.assertIn("组合", phone_finding.reason)

        self.assertEqual(findings[2].finding_type, FindingType.BANK_CARD)
        self.assertEqual(findings[2].mask_status, MaskStatus.MASKED)
        self.assertEqual(findings[3].finding_type, FindingType.ID_CARD)
        self.assertEqual(findings[3].mask_status, MaskStatus.MASKED)


if __name__ == "__main__":
    unittest.main()
