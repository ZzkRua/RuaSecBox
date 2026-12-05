"""Strict validators and masked-status recognizers for CN PII & bank cards."""

import datetime
import re

from ruasecbox.core.models import Confidence, Finding, FindingType, MaskStatus
from ruasecbox.core.redactor import redact_value

VALID_PROVINCE_CODES = frozenset(
    {
        "11", "12", "13", "14", "15",
        "21", "22", "23",
        "31", "32", "33", "34", "35", "36", "37",
        "41", "42", "43", "44", "45", "46",
        "50", "51", "52", "53", "54",
        "61", "62", "63", "64", "65",
        "71", "81", "82",
    }
)

ID_CARD_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
ID_CARD_CHECK_MAP = "10X98765432"

_ID_CARD_RE = re.compile(r"^[1-9]\d{16}[\dX]$")
_MASK_RUN_RE = re.compile(r"(?:\*{2,}|X{4,})")
_MASKED_ID_18_RE = re.compile(r"^\d{4}[0-9*X]{10,12}[0-9X]{2,4}$")
_MASKED_ID_COLLAPSED_6_RE = re.compile(r"^\d{6}\*{3,}[0-9X]{4}$")
_MASKED_ID_COLLAPSED_4_RE = re.compile(r"^\d{4}\*{4,}[0-9X]{4}$")

_CN_PHONE_PREFIX = r"1(?:3\d|4[01456789]|5[0-35-9]|6[2567]|7[0-8]|8\d|9[0-35-9])"
_CN_PHONE_RE = re.compile(rf"^{_CN_PHONE_PREFIX}\d{{8}}$")
_CN_PHONE_DUMMY_RE = re.compile(r"(\d)\1{7}$")
_MASKED_PHONE_RE = re.compile(
    rf"^{_CN_PHONE_PREFIX}(?:\*{{3,6}}|X{{3,6}})\d{{2,4}}$"
)
_MASKED_PHONE_4_RE = re.compile(
    rf"^{_CN_PHONE_PREFIX}\d(?:\*{{3,5}}|X{{3,5}})\d{{2,4}}$"
)

_BANK_CARD_PREFIXES = ("62", "4", "51", "52", "53", "54", "55", "35")
_MASKED_BANK_RE = re.compile(r"^\d{4,}(?:\*{4,}|X{4,})[0-9*X]*\d{4}$")


def _normalize_masked_candidate(candidate: str) -> str:
    """Strip whitespace and normalize full-width asterisks and lowercase 'x'."""
    return re.sub(r"\s+", "", candidate.strip()).replace("＊", "*").upper()


def compute_cn_id_checksum(first17: str) -> str:
    """Compute the GB 11643-1999 check character for the first 17 digits."""
    if len(first17) != 17 or not first17.isdigit():
        raise ValueError("first17 must be exactly 17 ASCII digits")
    total = sum(int(digit) * weight for digit, weight in zip(first17, ID_CARD_WEIGHTS))
    return ID_CARD_CHECK_MAP[total % 11]


def _parse_birth_date(yyyymmdd: str) -> datetime.date | None:
    """Parse YYYYMMDD into a valid date within [1900-01-01, today]."""
    if len(yyyymmdd) != 8 or not yyyymmdd.isdigit():
        return None
    year = int(yyyymmdd[:4])
    month = int(yyyymmdd[4:6])
    day = int(yyyymmdd[6:8])
    if year < 1900:
        return None
    try:
        birth_date = datetime.date(year, month, day)
    except ValueError:
        return None
    if birth_date > datetime.date.today():
        return None
    return birth_date


def is_valid_cn_id_card(candidate: str) -> bool:
    """Return True if ``candidate`` is an unmasked valid 18-digit CN ID card."""
    normalized = candidate.strip().upper()
    if not _ID_CARD_RE.fullmatch(normalized):
        return False
    if normalized[:2] not in VALID_PROVINCE_CODES:
        return False
    if _parse_birth_date(normalized[6:14]) is None:
        return False
    return compute_cn_id_checksum(normalized[:17]) == normalized[17]


def is_masked_cn_id_card(candidate: str) -> bool:
    """Return True if ``candidate`` matches a masked Chinese ID card pattern."""
    normalized = _normalize_masked_candidate(candidate)
    if not normalized or normalized[:2] not in VALID_PROVINCE_CODES:
        return False
    if not _MASK_RUN_RE.search(normalized[:-1]):
        return False
    if any(ch not in "0123456789*X" for ch in normalized):
        return False

    if len(normalized) == 18:
        if not _MASKED_ID_18_RE.fullmatch(normalized):
            return False
        # Reject stray 'X' in non-mask middle positions (only allowed in X{4,} runs or last char).
        cleaned_for_x = re.sub(r"X{4,}", lambda m: "*" * len(m.group(0)), normalized[:-1])
        if "X" in cleaned_for_x:
            return False
        year_part = normalized[6:10]
        if year_part.isdigit():
            year = int(year_part)
            if not (1900 <= year <= datetime.date.today().year):
                return False
        date_part = normalized[6:14]
        if date_part.isdigit() and _parse_birth_date(date_part) is None:
            return False
        return True

    if 13 <= len(normalized) <= 17 and _MASKED_ID_COLLAPSED_6_RE.fullmatch(normalized):
        return True
    if 12 <= len(normalized) <= 17 and _MASKED_ID_COLLAPSED_4_RE.fullmatch(normalized):
        return True
    return False


def is_valid_cn_phone(candidate: str) -> bool:
    """Return True if ``candidate`` is an unmasked valid 11-digit CN mobile number."""
    normalized = candidate.strip()
    if not _CN_PHONE_RE.fullmatch(normalized):
        return False
    if _CN_PHONE_DUMMY_RE.search(normalized):
        return False
    return True


def is_masked_cn_phone(candidate: str) -> bool:
    """Return True if ``candidate`` matches an 11-char masked CN mobile number."""
    normalized = _normalize_masked_candidate(candidate)
    if len(normalized) != 11:
        return False
    return bool(
        _MASKED_PHONE_RE.fullmatch(normalized)
        or _MASKED_PHONE_4_RE.fullmatch(normalized)
    )


def luhn_checksum_valid(digits: str) -> bool:
    """Validate pure digit string using the Luhn mod-10 algorithm."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_bank_card(candidate: str) -> bool:
    """Return True if ``candidate`` is an unmasked valid bank card number."""
    normalized = re.sub(r"[\s-]+", "", candidate.strip())
    if not normalized.isdigit() or not (16 <= len(normalized) <= 19):
        return False
    if not normalized.startswith(_BANK_CARD_PREFIXES):
        return False
    if len(set(normalized)) == 1:
        return False
    return luhn_checksum_valid(normalized)


def is_masked_bank_card(candidate: str) -> bool:
    """Return True if ``candidate`` matches a masked bank card pattern."""
    normalized = _normalize_masked_candidate(candidate).replace("-", "")
    if not (12 <= len(normalized) <= 19):
        return False
    if not normalized.startswith(_BANK_CARD_PREFIXES):
        return False
    return bool(_MASKED_BANK_RE.fullmatch(normalized))


def classify_candidate(
    candidate: str, finding_type: FindingType
) -> MaskStatus | None:
    """Classify a candidate value as unmasked, masked, or non-matching."""
    checks = {
        FindingType.ID_CARD: (is_valid_cn_id_card, is_masked_cn_id_card),
        FindingType.PHONE: (is_valid_cn_phone, is_masked_cn_phone),
        FindingType.BANK_CARD: (is_valid_bank_card, is_masked_bank_card),
    }
    unmasked_fn, masked_fn = checks[finding_type]
    if unmasked_fn(candidate):
        return MaskStatus.UNMASKED
    if masked_fn(candidate):
        return MaskStatus.MASKED
    return None


def inspect_single_value(
    candidate: str,
    *,
    source: str = "cli",
    location: str = "arg",
) -> list[Finding]:
    """Inspect one value across all 3 categories and return redacted findings."""
    findings: list[Finding] = []
    id_unmasked = False

    for finding_type in (FindingType.ID_CARD, FindingType.PHONE, FindingType.BANK_CARD):
        if finding_type is FindingType.BANK_CARD and id_unmasked:
            continue
        status = classify_candidate(candidate, finding_type)
        if status is None:
            continue
        if finding_type is FindingType.ID_CARD and status is MaskStatus.UNMASKED:
            id_unmasked = True
        confidence = (
            Confidence.HIGH
            if finding_type is FindingType.ID_CARD or status is MaskStatus.UNMASKED
            else Confidence.MEDIUM
        )
        reason = (
            "满足格式与校验规则"
            if status is MaskStatus.UNMASKED
            else "符合已脱敏格式特征"
        )
        findings.append(
            Finding(
                finding_type=finding_type,
                mask_status=status,
                confidence=confidence,
                redacted_value=redact_value(candidate, finding_type),
                source=source,
                location=location,
                reason=reason,
            )
        )
    return findings
