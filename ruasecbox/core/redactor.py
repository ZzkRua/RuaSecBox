"""Mandatory redaction helpers ensuring plaintext PII is never emitted or stored."""

import re

from ruasecbox.core.models import FindingType

_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_common(value: str) -> str:
    """Strip whitespace and convert full-width asterisks to ASCII '*'."""
    cleaned = _WHITESPACE_RE.sub("", value.strip())
    return cleaned.replace("＊", "*")


def _mask_middle(value: str, prefix_len: int, suffix_len: int) -> str:
    """Mask middle characters while falling back safely on short inputs."""
    length = len(value)
    if length == 0:
        return ""
    if length <= prefix_len + suffix_len or length <= 4:
        return "*" * length
    return f"{value[:prefix_len]}{'*' * (length - prefix_len - suffix_len)}{value[-suffix_len:]}"


def redact_id_card(value: str) -> str:
    """Redact a Chinese ID card keeping at most 4 leading and 4 trailing chars."""
    normalized = _normalize_common(value).upper()
    if len(normalized) == 18:
        return f"{normalized[:4]}{'*' * 10}{normalized[-4:]}"
    if len(normalized) > 6:
        return _mask_middle(normalized, 4, 2)
    return "*" * len(normalized)


def redact_phone(value: str) -> str:
    """Redact a Chinese mobile phone number to 3-prefix + 4-mask + 4-suffix."""
    normalized = _normalize_common(value)
    if normalized.startswith("+86"):
        normalized = normalized[3:]
    elif normalized.startswith("86-"):
        normalized = normalized[3:]
    normalized = normalized.replace("-", "")
    if len(normalized) == 11:
        return f"{normalized[:3]}****{normalized[-4:]}"
    if len(normalized) <= 4:
        return "*" * len(normalized)
    return _mask_middle(normalized, 3, 2)


def redact_bank_card(value: str) -> str:
    """Redact a bank card number keeping at most 4 leading and 4 trailing chars."""
    normalized = _normalize_common(value).replace("-", "")
    if len(normalized) >= 10:
        return _mask_middle(normalized, 4, 4)
    return _mask_middle(normalized, 2, 2)


def redact_value(value: str, finding_type: FindingType) -> str:
    """Dispatch value redaction according to ``finding_type``."""
    dispatch = {
        FindingType.ID_CARD: redact_id_card,
        FindingType.PHONE: redact_phone,
        FindingType.BANK_CARD: redact_bank_card,
    }
    return dispatch[finding_type](value)
