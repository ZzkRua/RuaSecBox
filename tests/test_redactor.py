"""Unit tests for mandatory PII redaction helpers."""

import unittest

from ruasecbox.core.models import FindingType
from ruasecbox.core.redactor import (
    redact_bank_card,
    redact_id_card,
    redact_phone,
    redact_value,
)


class RedactorTests(unittest.TestCase):
    def test_redact_id_card_18_chars(self) -> None:
        synthetic_id = "110101200001011234"
        redacted = redact_id_card(synthetic_id)
        self.assertEqual(redacted, "1101**********1234")
        self.assertNotIn("20000101", redacted)

    def test_redact_id_card_masked_and_short_edge_cases(self) -> None:
        self.assertEqual(redact_id_card(" 610102＊＊＊＊＊＊＊＊123x "), "6101**********123X")
        self.assertEqual(redact_id_card("610102****1234"), "6101********34")
        self.assertEqual(redact_id_card("123456"), "******")

    def test_redact_phone_standard_and_prefix(self) -> None:
        self.assertEqual(redact_phone("13912345678"), "139****5678")
        self.assertEqual(redact_phone("+86 139-1234-5678"), "139****5678")
        self.assertEqual(redact_phone("139＊＊＊＊5678"), "139****5678")
        self.assertEqual(redact_phone("1234"), "****")

    def test_redact_bank_card_16_and_19_digits(self) -> None:
        self.assertEqual(redact_bank_card("6222 0200 1111 2222"), "6222********2222")
        self.assertEqual(redact_bank_card("6222020011112223334"), "6222***********3334")
        self.assertEqual(redact_bank_card("12345678"), "12****78")

    def test_redact_value_dispatch(self) -> None:
        self.assertEqual(redact_value("110101200001011234", FindingType.ID_CARD), "1101**********1234")
        self.assertEqual(redact_value("13912345678", FindingType.PHONE), "139****5678")
        self.assertEqual(redact_value("6222020011112222", FindingType.BANK_CARD), "6222********2222")


if __name__ == "__main__":
    unittest.main()
