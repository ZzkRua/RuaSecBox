"""Core domain models for RuaSecBox findings and aggregated reports."""

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class FindingType(str, Enum):
    """Supported sensitive data categories."""

    ID_CARD = "id_card"
    PHONE = "phone"
    BANK_CARD = "bank_card"

    @property
    def label(self) -> str:
        labels = {
            FindingType.ID_CARD: "身份证号",
            FindingType.PHONE: "手机号",
            FindingType.BANK_CARD: "银行卡号",
        }
        return labels[self]


ALL_FINDING_TYPES: tuple[FindingType, ...] = (
    FindingType.ID_CARD,
    FindingType.BANK_CARD,
    FindingType.PHONE,
)


def format_enabled_types_display(enabled_types: Iterable[FindingType] | None) -> str:
    """Format a clear Chinese scope description showing enabled and omitted PII types."""
    selected = tuple(dict.fromkeys(enabled_types)) if enabled_types is not None else ()
    if not selected or set(selected) == set(ALL_FINDING_TYPES):
        return "身份证号、银行卡号、手机号（全量）"
    selected_set = set(selected)
    included = [t.label for t in ALL_FINDING_TYPES if t in selected_set]
    excluded = [t.label for t in ALL_FINDING_TYPES if t not in selected_set]
    if not excluded:
        return "、".join(included) + "（全量）"
    return f"{'、'.join(included)}（未检测：{'、'.join(excluded)}）"


class MaskStatus(str, Enum):
    """Whether the candidate value was already masked in the source text."""

    UNMASKED = "unmasked"
    MASKED = "masked"

    @property
    def label(self) -> str:
        labels = {
            MaskStatus.UNMASKED: "原文未脱敏",
            MaskStatus.MASKED: "原文已脱敏",
        }
        return labels[self]


class Confidence(str, Enum):
    """Confidence level of a finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Finding:
    """Immutable finding record that intentionally omits raw plaintext values."""

    finding_type: FindingType
    mask_status: MaskStatus
    confidence: Confidence
    redacted_value: str
    source: str
    location: str
    snippet: str = ""
    reason: str = ""


BULK_MASKED_THRESHOLD = 50

_RISK_ORDER = {
    "high": 0,
    "medium": 1,
    "masked_bulk": 2,
    "safe_masked": 3,
    "error": 4,
    "clean": 5,
}

MANUAL_REVIEW_LABELS = {
    "captcha": "需人工过验证码",
    "empty_pdf": "疑似扫描件PDF",
    "oversized_doc": "超大文档",
    "legacy_office": "旧版Office文档",
    "archive": "压缩包附件",
}

_MANUAL_REVIEW_ORDER = {
    "captcha": 0,
    "empty_pdf": 1,
    "oversized_doc": 2,
    "legacy_office": 3,
    "archive": 4,
}


@dataclass(frozen=True)
class SourceReport:
    """Aggregated audit result for a single local file or remote resource."""

    source: str
    source_type: str
    findings: tuple[Finding, ...] = ()
    error: str = ""
    empty_text: bool = False
    manual_review_reason: str = ""
    referrer: str = ""
    note: str = ""
    url: str = ""
    status_code: int = 0
    content_length: int = 0
    path_chain: tuple[str, ...] = ()
    duplicate_of: str = ""

    @property
    def needs_manual_review(self) -> bool:
        return bool(self.manual_review_reason)

    @property
    def manual_review_label(self) -> str:
        return MANUAL_REVIEW_LABELS.get(self.manual_review_reason, self.manual_review_reason)

    @property
    def unmasked_findings(self) -> tuple[Finding, ...]:
        return tuple(
            item for item in self.findings if item.mask_status is MaskStatus.UNMASKED
        )

    @property
    def masked_findings(self) -> tuple[Finding, ...]:
        return tuple(
            item for item in self.findings if item.mask_status is MaskStatus.MASKED
        )

    @property
    def unmasked_count(self) -> int:
        return len(self.unmasked_findings)

    @property
    def masked_count(self) -> int:
        return len(self.masked_findings)

    @property
    def unique_unmasked_count(self) -> int:
        return len(
            {(item.finding_type, item.redacted_value) for item in self.unmasked_findings}
        )

    @property
    def unique_masked_count(self) -> int:
        return len(
            {(item.finding_type, item.redacted_value) for item in self.masked_findings}
        )

    @property
    def unique_masked_high_value_count(self) -> int:
        return len(
            {
                (item.finding_type, item.redacted_value)
                for item in self.masked_findings
                if item.finding_type in (FindingType.ID_CARD, FindingType.BANK_CARD)
            }
        )

    @property
    def is_bulk_masked(self) -> bool:
        return (
            self.unmasked_count == 0
            and self.unique_masked_high_value_count >= BULK_MASKED_THRESHOLD
        )

    @property
    def has_combo_leak(self) -> bool:
        unmasked = self.unmasked_findings
        distinct_types = {item.finding_type for item in unmasked}
        if len(distinct_types) >= 2:
            return True
        high_value_count = sum(
            1
            for item in unmasked
            if item.finding_type in (FindingType.ID_CARD, FindingType.BANK_CARD)
        )
        return high_value_count >= 3

    @property
    def risk_level(self) -> str:
        if self.error and not self.findings:
            return "error"
        unmasked = self.unmasked_findings
        if self.has_combo_leak or any(
            item.finding_type in (FindingType.ID_CARD, FindingType.BANK_CARD)
            for item in unmasked
        ):
            return "high"
        if unmasked:
            return "medium"
        if self.is_bulk_masked:
            return "masked_bulk"
        if self.masked_count > 0:
            return "safe_masked"
        return "clean"


@dataclass(frozen=True)
class ScanResult:
    """Aggregated collection of ``SourceReport`` objects from a scan run."""

    reports: tuple[SourceReport, ...] = ()
    scanned_at: str = ""
    enabled_types: tuple[FindingType, ...] = ()

    @property
    def enabled_types_display(self) -> str:
        return format_enabled_types_display(self.enabled_types)

    @property
    def total_sources(self) -> int:
        return len(self.reports)

    @property
    def total_unmasked(self) -> int:
        return sum(report.unmasked_count for report in self.reports)

    @property
    def total_masked(self) -> int:
        return sum(report.masked_count for report in self.reports)

    @property
    def high_risk_sources(self) -> int:
        return sum(1 for report in self.reports if report.risk_level == "high")

    @property
    def medium_risk_sources(self) -> int:
        return sum(1 for report in self.reports if report.risk_level == "medium")

    @property
    def safe_masked_sources(self) -> int:
        return sum(1 for report in self.reports if report.risk_level == "safe_masked")

    @property
    def masked_bulk_sources(self) -> int:
        return sum(1 for report in self.reports if report.risk_level == "masked_bulk")

    @property
    def failed_sources(self) -> int:
        return sum(1 for report in self.reports if report.error)

    @property
    def attachment_sources(self) -> int:
        return sum(
            1
            for report in self.reports
            if report.source_type in ("pdf", "xlsx", "docx", "csv", "txt")
        )

    @property
    def unmasked_attachment_sources(self) -> int:
        return sum(
            1
            for report in self.reports
            if report.unmasked_count > 0
            and report.source_type in ("pdf", "xlsx", "docx", "csv", "txt")
        )

    @property
    def unique_unmasked_by_type(self) -> dict[str, int]:
        buckets: dict[FindingType, set[str]] = {
            FindingType.ID_CARD: set(),
            FindingType.BANK_CARD: set(),
            FindingType.PHONE: set(),
        }
        for report in self.reports:
            for item in report.unmasked_findings:
                buckets[item.finding_type].add(item.redacted_value)
        return {ftype.value: len(vals) for ftype, vals in buckets.items()}

    @property
    def unique_masked_by_type(self) -> dict[str, int]:
        buckets: dict[FindingType, set[str]] = {
            FindingType.ID_CARD: set(),
            FindingType.BANK_CARD: set(),
            FindingType.PHONE: set(),
        }
        for report in self.reports:
            for item in report.masked_findings:
                buckets[item.finding_type].add(item.redacted_value)
        return {ftype.value: len(vals) for ftype, vals in buckets.items()}

    @property
    def unique_unmasked_total(self) -> int:
        return sum(self.unique_unmasked_by_type.values())

    @property
    def unique_masked_total(self) -> int:
        return sum(self.unique_masked_by_type.values())

    @property
    def empty_pdf_sources(self) -> int:
        return sum(
            1
            for report in self.reports
            if report.source_type == "pdf" and report.empty_text
        )

    @property
    def manual_review_reports(self) -> tuple[SourceReport, ...]:
        return tuple(
            sorted(
                (report for report in self.reports if report.needs_manual_review),
                key=lambda r: (
                    _MANUAL_REVIEW_ORDER.get(r.manual_review_reason, 99),
                    r.source,
                ),
            )
        )

    @property
    def manual_review_count(self) -> int:
        return sum(1 for report in self.reports if report.needs_manual_review)

    @property
    def sorted_reports(self) -> tuple[SourceReport, ...]:
        return tuple(
            sorted(
                self.reports,
                key=lambda r: (_RISK_ORDER.get(r.risk_level, 99), -r.unmasked_count, r.source),
            )
        )
