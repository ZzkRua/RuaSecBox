"""Unit tests for CN ID card, CN phone, and bank card validators."""

import unittest

from ruasecbox.core.models import FindingType, MaskStatus
from ruasecbox.modules.leak.validators import (
    classify_candidate,
    compute_cn_id_checksum,
    inspect_single_value,
    is_masked_bank_card,
    is_masked_cn_id_card,
    is_masked_cn_phone,
    is_valid_bank_card,
    is_valid_cn_id_card,
    is_valid_cn_phone,
    luhn_checksum_valid,
)


def make_synthetic_id(prefix17: str) -> str:
    return prefix17 + compute_cn_id_checksum(prefix17)


def make_synthetic_luhn(prefix_without_check: str) -> str:
    for digit in "0123456789":
        candidate = prefix_without_check + digit
        if luhn_checksum_valid(candidate):
            return candidate
    raise AssertionError("Failed to build Luhn number")


class ValidatorTests(unittest.TestCase):
    def test_valid_synthetic_cn_id_cards(self) -> None:
        normal_id = make_synthetic_id("11010119990512001")
        leap_id = make_synthetic_id("61010220000229001")
        # Find a 17-digit synthetic prefix whose GB 11643-1999 check char is 'X'.
        x_prefix = next(
            f"31010119980715{seq:03d}"
            for seq in range(1, 20)
            if compute_cn_id_checksum(f"31010119980715{seq:03d}") == "X"
        )
        x_id = x_prefix + "X"

        self.assertTrue(is_valid_cn_id_card(normal_id))
        self.assertTrue(is_valid_cn_id_card(leap_id))
        self.assertTrue(is_valid_cn_id_card(x_id.lower()))

    def test_invalid_cn_id_cards(self) -> None:
        valid_id = make_synthetic_id("11010119990512001")
        wrong_check_digit = "0" if valid_id[-1] != "0" else "1"
        bad_checksum = valid_id[:-1] + wrong_check_digit
        bad_province = make_synthetic_id("99010119990512001")
        bad_leap_day = make_synthetic_id("11010120010229001")
        future_birth = make_synthetic_id("11010120990101001")

        self.assertFalse(is_valid_cn_id_card(bad_checksum))
        self.assertFalse(is_valid_cn_id_card(bad_province))
        self.assertFalse(is_valid_cn_id_card(bad_leap_day))
        self.assertFalse(is_valid_cn_id_card(future_birth))
        self.assertFalse(is_valid_cn_id_card("11010119990512001"))  # 17 chars
        self.assertFalse(is_valid_cn_id_card("1101011999051200112"))  # 19 chars

    def test_masked_cn_id_cards(self) -> None:
        self.assertTrue(is_masked_cn_id_card("610102********1234"))
        self.assertTrue(is_masked_cn_id_card("6101**********123X"))
        self.assertTrue(is_masked_cn_id_card("610102****1234"))
        self.assertTrue(is_masked_cn_id_card("610102＊＊＊＊＊＊＊＊1234"))
        self.assertTrue(is_masked_cn_id_card("610102XXXXXXXX1234"))

        self.assertFalse(is_masked_cn_id_card("990102********1234"))
        self.assertFalse(is_masked_cn_id_card("61010220010229**34"))
        self.assertFalse(is_masked_cn_id_card("1101X2********1234"))
        self.assertFalse(is_masked_cn_id_card(make_synthetic_id("61010219990512001")))

    def test_cn_phone_valid_and_masked(self) -> None:
        self.assertTrue(is_valid_cn_phone("13812345678"))
        self.assertTrue(is_valid_cn_phone("19912345678"))
        self.assertFalse(is_valid_cn_phone("12012345678"))
        self.assertFalse(is_valid_cn_phone("14212345678"))
        self.assertFalse(is_valid_cn_phone("13800000000"))

        self.assertTrue(is_masked_cn_phone("138****5678"))
        self.assertTrue(is_masked_cn_phone("1381***5678"))
        self.assertTrue(is_masked_cn_phone("138XXXX5678"))
        self.assertFalse(is_masked_cn_phone("120****5678"))
        self.assertFalse(is_masked_cn_phone("138****567"))

    def test_bank_card_valid_and_masked(self) -> None:
        card16 = make_synthetic_luhn("622202001111222")
        card19 = make_synthetic_luhn("622202001111222333")
        visa16 = make_synthetic_luhn("411111111111111")
        mc16 = make_synthetic_luhn("520000111111222")

        self.assertTrue(is_valid_bank_card(card16))
        self.assertTrue(is_valid_bank_card(card19))
        self.assertTrue(is_valid_bank_card(visa16))
        self.assertTrue(is_valid_bank_card(mc16))

        bad_luhn = card16[:-1] + ("0" if card16[-1] != "0" else "1")
        self.assertFalse(is_valid_bank_card(bad_luhn))
        self.assertFalse(is_valid_bank_card(make_synthetic_luhn("888888111111222")))

        self.assertTrue(is_masked_bank_card("6222********1234"))
        self.assertTrue(is_masked_bank_card("6222-****-****-1234"))
        self.assertFalse(is_masked_bank_card("8888********1234"))

    def test_classify_and_inspect_single_value(self) -> None:
        # Construct an 18-digit valid ID starting with 62 that also satisfies Luhn if unchecked.
        # Verify unmasked ID_CARD does not duplicate as BANK_CARD.
        prefix17 = next(
            f"62010219990101{seq:03d}"
            for seq in range(1, 30)
            if compute_cn_id_checksum(f"62010219990101{seq:03d}").isdigit()
            and luhn_checksum_valid(
                f"62010219990101{seq:03d}"
                + compute_cn_id_checksum(f"62010219990101{seq:03d}")
            )
        )
        synthetic_62_id = make_synthetic_id(prefix17)

        self.assertEqual(
            classify_candidate(synthetic_62_id, FindingType.ID_CARD),
            MaskStatus.UNMASKED,
        )
        self.assertEqual(
            classify_candidate("610102********1234", FindingType.ID_CARD),
            MaskStatus.MASKED,
        )
        self.assertIsNone(classify_candidate("not-a-secret", FindingType.ID_CARD))

        findings = inspect_single_value(synthetic_62_id)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.finding_type, FindingType.ID_CARD)
        self.assertEqual(finding.mask_status, MaskStatus.UNMASKED)
        self.assertEqual(finding.redacted_value, f"6201**********{synthetic_62_id[-4:]}")
        self.assertFalse(hasattr(finding, "raw_value"))
        self.assertNotIn("19990101", finding.redacted_value)


if __name__ == "__main__":
    unittest.main()
