"""Context-aware sensitive information detector with cross-redacted snippets."""

import re
from dataclasses import dataclass, replace
from typing import Iterable

from ruasecbox.core.models import Confidence, Finding, FindingType, MaskStatus
from ruasecbox.core.redactor import redact_value
from ruasecbox.modules.leak.validators import (
    is_masked_bank_card,
    is_masked_cn_id_card,
    is_masked_cn_phone,
    is_valid_bank_card,
    is_valid_cn_id_card,
    is_valid_cn_phone,
)

ID_KEYWORDS = (
    "身份证",
    "证件号",
    "身份号",
    "公民身份",
    "idcard",
    "id_card",
    "id number",
)

BANK_KEYWORDS = (
    "银行卡",
    "卡号",
    "开户行",
    "银行账号",
    "银行账户",
    "银联",
    "农行",
    "工行",
    "建行",
    "中行",
    "邮储",
    "招行",
    "交行",
    "发放账号",
    "资助卡",
    "bank",
    "card",
)

PHONE_KEYWORDS = (
    "手机",
    "电话",
    "联系方式",
    "联系电话",
    "本人电话",
    "家长电话",
    "移动电话",
    "tel",
    "phone",
    "mobile",
    "公示",
    "名单",
)

PHONE_NEGATIVE_KEYWORDS = (
    "学号",
    "工号",
    "订单号",
    "单号",
    "编号",
    "流水号",
    "时间戳",
    "timestamp",
    "order",
    "序号",
    "考生号",
    "准考证号",
    "学籍号",
    "合同号",
    "快递单号",
    "发票号",
    "申请编号",
)

OFFICE_PHONE_KEYWORDS = (
    "监督电话",
    "举报电话",
    "咨询电话",
    "招生电话",
    "办公电话",
    "值班电话",
    "服务热线",
    "投诉电话",
    "传真",
    "fax",
    "招生办",
    "招办",
    "办公室电话",
)

NEAR_OFFICE_PHONE_KEYWORDS = (
    "工作日",
    "异议",
    "申诉",
)

_UNMASKED_ID_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z])[1-9]\d{16}[\dXx](?![0-9A-Za-z])"
)
_UNMASKED_BANK_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z])\d(?:[ -]?\d){15,18}(?![0-9A-Za-z])"
)
_UNMASKED_PHONE_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z])1[3-9]\d{9}(?![0-9A-Za-z])"
)
_MASKED_ID_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z*＊])\d{4,}[0-9*＊Xx]{4,14}[0-9Xx](?![0-9A-Za-z*＊])"
)
_MASKED_BANK_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z*＊])\d{4,}[ -]?(?:[*＊Xx]{4,}|[0-9*＊Xx -]{4,15})\d{4}(?![0-9A-Za-z*＊])"
)
_MASKED_PHONE_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z*＊])1[3-9]\d[*＊Xx0-9]{4,7}\d{2,4}(?![0-9A-Za-z*＊])"
)


@dataclass(frozen=True)
class TextChunk:
    """Normalized unit of extracted text with source location and optional context."""

    text: str
    location: str
    context_hint: str = ""


@dataclass(frozen=True)
class _CandidateMatch:
    priority: int
    start: int
    end: int
    finding_type: FindingType
    mask_status: MaskStatus
    confidence: Confidence
    raw_text: str
    reason: str


def _contains_any(haystack: str, keywords: tuple[str, ...]) -> bool:
    lowered = haystack.lower()
    return any(kw in lowered for kw in keywords)


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def _evaluate_id_card(
    raw: str,
    *,
    mask_status: MaskStatus,
    has_id_kw: bool,
) -> tuple[Confidence, str]:
    if mask_status is MaskStatus.UNMASKED:
        return Confidence.HIGH, "满足 GB 11643-1999 身份证校验"
    confidence = Confidence.HIGH if has_id_kw else Confidence.MEDIUM
    return confidence, "符合已脱敏身份证格式"


def _evaluate_bank_card(
    *,
    mask_status: MaskStatus,
    has_bank_kw: bool,
    strict_bank_context: bool,
) -> tuple[Confidence, str] | None:
    if strict_bank_context and not has_bank_kw:
        return None
    if mask_status is MaskStatus.UNMASKED:
        reason = (
            "满足银行卡 Luhn 校验且命中银行卡上下文"
            if has_bank_kw
            else "满足银行卡 Luhn 校验"
        )
        return Confidence.HIGH, reason
    reason = (
        "符合已脱敏银行卡格式且命中银行卡上下文"
        if has_bank_kw
        else "符合已脱敏银行卡格式"
    )
    return Confidence.MEDIUM, reason


def _evaluate_phone(
    text: str,
    start: int,
    *,
    mask_status: MaskStatus,
    has_phone_kw: bool,
    window_ctx: str = "",
    context_hint: str = "",
) -> tuple[Confidence, str] | None:
    left_ctx = text[max(0, start - 15) : start]
    near_left_ctx = text[max(0, start - 8) : start]
    if _contains_any(left_ctx, PHONE_NEGATIVE_KEYWORDS) and not has_phone_kw:
        return None
    if (
        (
            _contains_any(window_ctx, OFFICE_PHONE_KEYWORDS)
            or _contains_any(near_left_ctx, NEAR_OFFICE_PHONE_KEYWORDS)
        )
        and not _contains_any(context_hint, ("手机", "电话"))
        and not _contains_any(
            window_ctx, ("个人手机", "本人手机", "学生手机", "家长手机")
        )
    ):
        return None
    if mask_status is MaskStatus.UNMASKED:
        if has_phone_kw:
            return Confidence.HIGH, "满足手机号段校验且命中联系方式上下文"
        return Confidence.MEDIUM, "满足手机号段校验"
    if has_phone_kw:
        return Confidence.MEDIUM, "符合已脱敏手机号格式且命中联系方式上下文"
    return Confidence.LOW, "符合已脱敏手机号格式"


def _collect_candidates(
    text: str,
    *,
    context_hint: str,
    strict_bank_context: bool,
) -> list[_CandidateMatch]:
    candidates: list[_CandidateMatch] = []

    def window_context(start: int, end: int) -> str:
        return f"{context_hint} {text[max(0, start - 40) : min(len(text), end + 40)]}"

    for match in _UNMASKED_ID_CANDIDATE_RE.finditer(text):
        raw = match.group(0)
        if not is_valid_cn_id_card(raw):
            continue
        ctx = window_context(match.start(), match.end())
        conf, reason = _evaluate_id_card(
            raw,
            mask_status=MaskStatus.UNMASKED,
            has_id_kw=_contains_any(ctx, ID_KEYWORDS),
        )
        candidates.append(
            _CandidateMatch(
                0, match.start(), match.end(), FindingType.ID_CARD, MaskStatus.UNMASKED, conf, raw, reason
            )
        )

    for match in _UNMASKED_BANK_CANDIDATE_RE.finditer(text):
        raw = match.group(0)
        if not is_valid_bank_card(raw):
            continue
        ctx = window_context(match.start(), match.end())
        evaluated = _evaluate_bank_card(
            mask_status=MaskStatus.UNMASKED,
            has_bank_kw=_contains_any(ctx, BANK_KEYWORDS),
            strict_bank_context=strict_bank_context,
        )
        if evaluated is None:
            continue
        conf, reason = evaluated
        candidates.append(
            _CandidateMatch(
                1, match.start(), match.end(), FindingType.BANK_CARD, MaskStatus.UNMASKED, conf, raw, reason
            )
        )

    for match in _UNMASKED_PHONE_CANDIDATE_RE.finditer(text):
        raw = match.group(0)
        if not is_valid_cn_phone(raw):
            continue
        ctx = window_context(match.start(), match.end())
        evaluated = _evaluate_phone(
            text,
            match.start(),
            mask_status=MaskStatus.UNMASKED,
            has_phone_kw=_contains_any(ctx, PHONE_KEYWORDS),
            window_ctx=ctx,
            context_hint=context_hint,
        )
        if evaluated is None:
            continue
        conf, reason = evaluated
        candidates.append(
            _CandidateMatch(
                2, match.start(), match.end(), FindingType.PHONE, MaskStatus.UNMASKED, conf, raw, reason
            )
        )

    # Masked spans: collect by span and disambiguate ID_CARD vs BANK_CARD if both match.
    masked_spans: dict[tuple[int, int], str] = {}
    for pattern in (
        _MASKED_ID_CANDIDATE_RE,
        _MASKED_BANK_CANDIDATE_RE,
        _MASKED_PHONE_CANDIDATE_RE,
    ):
        for match in pattern.finditer(text):
            masked_spans[(match.start(), match.end())] = match.group(0)

    for (start, end), raw in sorted(masked_spans.items()):
        ctx = window_context(start, end)
        has_id_kw = _contains_any(ctx, ID_KEYWORDS)
        has_bank_kw = _contains_any(ctx, BANK_KEYWORDS)
        has_phone_kw = _contains_any(ctx, PHONE_KEYWORDS)

        id_ok = is_masked_cn_id_card(raw)
        bank_ok = is_masked_bank_card(raw)
        phone_ok = is_masked_cn_phone(raw)

        if id_ok and bank_ok:
            compact_len = len(re.sub(r"[\s-]+", "", raw))
            if has_bank_kw and not has_id_kw:
                id_ok = False
            elif has_id_kw:
                bank_ok = False
            elif compact_len == 18:
                bank_ok = False
            elif compact_len in (16, 19):
                id_ok = False
            else:
                bank_ok = False

        if id_ok:
            conf, reason = _evaluate_id_card(
                raw, mask_status=MaskStatus.MASKED, has_id_kw=has_id_kw
            )
            candidates.append(
                _CandidateMatch(
                    3, start, end, FindingType.ID_CARD, MaskStatus.MASKED, conf, raw, reason
                )
            )
        elif bank_ok:
            evaluated = _evaluate_bank_card(
                mask_status=MaskStatus.MASKED,
                has_bank_kw=has_bank_kw,
                strict_bank_context=strict_bank_context,
            )
            if evaluated is not None:
                conf, reason = evaluated
                candidates.append(
                    _CandidateMatch(
                        3, start, end, FindingType.BANK_CARD, MaskStatus.MASKED, conf, raw, reason
                    )
                )
        elif phone_ok:
            evaluated = _evaluate_phone(
                text,
                start,
                mask_status=MaskStatus.MASKED,
                has_phone_kw=has_phone_kw,
                window_ctx=ctx,
                context_hint=context_hint,
            )
            if evaluated is not None:
                conf, reason = evaluated
                candidates.append(
                    _CandidateMatch(
                        4, start, end, FindingType.PHONE, MaskStatus.MASKED, conf, raw, reason
                    )
                )

    return candidates


def detect_in_text(
    text: str,
    *,
    source: str,
    location: str,
    context_hint: str = "",
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
) -> list[Finding]:
    """Detect sensitive values in ``text`` and build cross-redacted snippets."""
    if not text:
        return []

    candidates = _collect_candidates(
        text,
        context_hint=context_hint,
        strict_bank_context=strict_bank_context,
    )
    if not candidates:
        return []

    # Resolve overlapping spans by priority, then longer span, then earlier offset.
    accepted: list[_CandidateMatch] = []
    for cand in sorted(
        candidates, key=lambda c: (c.priority, -(c.end - c.start), c.start)
    ):
        if any(_overlaps(cand.start, cand.end, kept.start, kept.end) for kept in accepted):
            continue
        accepted.append(cand)

    accepted_sorted = sorted(accepted, key=lambda c: c.start)
    if enabled_types is not None:
        allowed_set = frozenset(enabled_types)
        accepted_sorted = [
            item for item in accepted_sorted if item.finding_type in allowed_set
        ]
        if not accepted_sorted:
            return []

    # Redact ALL accepted spans in one pass so snippets never leak neighboring PII.
    pieces: list[str] = []
    cursor = 0
    redacted_len = 0
    span_offsets: list[tuple[int, int, str]] = []
    for item in accepted_sorted:
        prefix = text[cursor:item.start]
        pieces.append(prefix)
        redacted_len += len(prefix)
        new_start = redacted_len
        redacted = redact_value(item.raw_text, item.finding_type)
        pieces.append(redacted)
        redacted_len += len(redacted)
        span_offsets.append((new_start, redacted_len, redacted))
        cursor = item.end
    pieces.append(text[cursor:])
    globally_redacted_text = "".join(pieces)

    findings: list[Finding] = []
    for item, (new_start, new_end, redacted) in zip(accepted_sorted, span_offsets):
        win_start = max(0, new_start - 60)
        win_end = min(len(globally_redacted_text), new_end + 60)
        snippet = re.sub(r"\s+", " ", globally_redacted_text[win_start:win_end]).strip()
        findings.append(
            Finding(
                finding_type=item.finding_type,
                mask_status=item.mask_status,
                confidence=item.confidence,
                redacted_value=redacted,
                source=source,
                location=location,
                snippet=snippet,
                reason=item.reason,
            )
        )
    return findings


def detect_chunks(
    chunks: list[TextChunk],
    *,
    source: str,
    strict_bank_context: bool = True,
    enabled_types: Iterable[FindingType] | None = None,
) -> list[Finding]:
    """Run context-aware detection across extracted chunks with combo promotion."""
    findings: list[Finding] = []
    for chunk in chunks:
        findings.extend(
            detect_in_text(
                chunk.text,
                source=source,
                location=chunk.location,
                context_hint=chunk.context_hint,
                strict_bank_context=strict_bank_context,
                enabled_types=enabled_types,
            )
        )

    has_high_value_unmasked = any(
        f.mask_status is MaskStatus.UNMASKED
        and f.finding_type in (FindingType.ID_CARD, FindingType.BANK_CARD)
        for f in findings
    )
    if not has_high_value_unmasked:
        return findings

    promoted: list[Finding] = []
    for item in findings:
        if (
            item.finding_type is FindingType.PHONE
            and item.mask_status is MaskStatus.UNMASKED
            and item.confidence is not Confidence.HIGH
        ):
            promoted.append(
                replace(
                    item,
                    confidence=Confidence.HIGH,
                    reason="同源存在组合敏感信息泄露",
                )
            )
        else:
            promoted.append(item)
    return promoted
