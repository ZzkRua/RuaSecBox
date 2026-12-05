"""Aggregated terminal, Markdown, and JSON report renderers (strictly redacted)."""

import json
from collections import Counter
from typing import Any

from ruasecbox.core.models import Finding, FindingType, ScanResult, SourceReport

_RISK_BADGES = {
    "high": "高危",
    "medium": "中危",
    "masked_bulk": "批量弱脱敏",
    "safe_masked": "已脱敏安全",
    "error": "解析失败",
    "clean": "无命中",
}


def _risk_badge(report: SourceReport) -> str:
    if report.risk_level == "high" and report.has_combo_leak:
        return "[高危·组合/批量]"
    return f"[{_RISK_BADGES.get(report.risk_level, report.risk_level)}]"


def _type_counts_text(findings: tuple[Finding, ...]) -> str:
    counts = Counter(item.finding_type for item in findings)
    parts: list[str] = []
    for ftype in (FindingType.ID_CARD, FindingType.BANK_CARD, FindingType.PHONE):
        count = counts.get(ftype, 0)
        if count:
            parts.append(f"{ftype.label} {count} 条")
    return "，".join(parts)


def _unique_by_type_text(by_type: dict[str, int]) -> str:
    labels = (
        ("id_card", "身份证号"),
        ("bank_card", "银行卡号"),
        ("phone", "手机号"),
    )
    parts = [f"{label} {by_type.get(key, 0)} 个" for key, label in labels if by_type.get(key, 0)]
    return " | ".join(parts) if parts else "0"


def report_to_dict(report: SourceReport) -> dict[str, Any]:
    """Serialize a single ``SourceReport`` into a strictly redacted JSON-safe dict."""
    return {
        "source": report.source,
        "url": report.url,
        "source_type": report.source_type,
        "risk_level": report.risk_level,
        "has_combo_leak": report.has_combo_leak,
        "is_bulk_masked": report.is_bulk_masked,
        "unmasked_count": report.unmasked_count,
        "masked_count": report.masked_count,
        "unique_unmasked_count": report.unique_unmasked_count,
        "unique_masked_count": report.unique_masked_count,
        "error": report.error,
        "empty_text": report.empty_text,
        "manual_review_reason": report.manual_review_reason,
        "manual_review_label": report.manual_review_label,
        "referrer": report.referrer,
        "note": report.note,
        "status_code": report.status_code,
        "content_length": report.content_length,
        "path_chain": list(report.path_chain),
        "duplicate_of": report.duplicate_of,
        "findings": [
            {
                "finding_type": item.finding_type.value,
                "finding_label": item.finding_type.label,
                "mask_status": item.mask_status.value,
                "mask_label": item.mask_status.label,
                "confidence": item.confidence.value,
                "redacted_value": item.redacted_value,
                "location": item.location,
                "snippet": item.snippet,
                "reason": item.reason,
            }
            for item in report.findings
        ],
    }


def result_summary_dict(result: ScanResult) -> dict[str, Any]:
    """Build summary metrics dictionary for ``ScanResult``."""
    return {
        "scanned_at": result.scanned_at,
        "enabled_types": [t.value for t in result.enabled_types],
        "enabled_types_display": result.enabled_types_display,
        "total_sources": result.total_sources,
        "high_risk_sources": result.high_risk_sources,
        "medium_risk_sources": result.medium_risk_sources,
        "masked_bulk_sources": result.masked_bulk_sources,
        "safe_masked_sources": result.safe_masked_sources,
        "failed_sources": result.failed_sources,
        "attachment_sources": result.attachment_sources,
        "unmasked_attachment_sources": result.unmasked_attachment_sources,
        "empty_pdf_sources": result.empty_pdf_sources,
        "manual_review_count": result.manual_review_count,
        "total_unmasked": result.total_unmasked,
        "total_masked": result.total_masked,
        "unique_unmasked_total": result.unique_unmasked_total,
        "unique_masked_total": result.unique_masked_total,
        "unique_unmasked_by_type": result.unique_unmasked_by_type,
        "unique_masked_by_type": result.unique_masked_by_type,
    }


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    """Build complete redacted dictionary payload for ``ScanResult``."""
    return {
        "summary": result_summary_dict(result),
        "reports": [report_to_dict(report) for report in result.sorted_reports],
    }


def format_terminal_summary(
    result: ScanResult,
    *,
    show_masked: bool = False,
    max_samples: int = 3,
) -> str:
    """Format a compact, risk-sorted Chinese summary for terminal display."""
    unmasked_by_type = result.unique_unmasked_by_type
    masked_by_type = result.unique_masked_by_type
    lines = [
        "=== RuaSecBox 敏感信息泄露审计汇总 ===",
    ]
    if result.scanned_at:
        lines.append(f"扫描时间: {result.scanned_at} | 本次检测范围: {result.enabled_types_display}")
    else:
        lines.append(f"本次检测范围: {result.enabled_types_display}")
    lines.extend(
        [
            (
                f"扫描来源: {result.total_sources} 个 | "
                f"高危来源: {result.high_risk_sources} | "
                f"中危来源: {result.medium_risk_sources} | "
                f"批量弱脱敏来源: {result.masked_bulk_sources} | "
                f"已脱敏安全来源: {result.safe_masked_sources} | "
                f"失败: {result.failed_sources}"
            ),
        (
            f"去重危害量化: [未脱敏] {_unique_by_type_text(unmasked_by_type)} "
            f"(共 {result.unique_unmasked_total} 个 / 原始 {result.total_unmasked} 条，"
            f"涉及未脱敏附件 {result.unmasked_attachment_sources} 个)"
        ),
        (
            f"弱脱敏/已脱敏量化: [已脱敏] {_unique_by_type_text(masked_by_type)} "
            f"(共 {result.unique_masked_total} 个 / 原始 {result.total_masked} 条) | "
            f"已解析附件: {result.attachment_sources} 个（疑似扫描件 PDF: {result.empty_pdf_sources} 个） | "
            f"待人工核验: {result.manual_review_count} 条"
        ),
        ]
    )

    interesting = [
        r
        for r in result.sorted_reports
        if r.unmasked_count > 0 or r.masked_count > 0 or r.error
    ]
    manual_items = result.manual_review_reports

    if not interesting and not manual_items:
        lines.append("未在扫描目标中发现敏感信息或解析异常。")
        return "\n".join(lines)

    for report in interesting:
        lines.append("")
        lines.append(f"{_risk_badge(report)} {report.source} ({report.source_type})")
        if report.note or report.status_code or report.referrer:
            nav_parts: list[str] = []
            if report.note:
                nav_parts.append(f"链接文字: {report.note}")
            if report.status_code:
                nav_parts.append(f"状态: HTTP {report.status_code}（未携带凭据）")
            if report.referrer and report.referrer != report.source:
                nav_parts.append(f"来源页: {report.referrer}")
            lines.append("  - 复现导航: " + " | ".join(nav_parts))
        if len(report.path_chain) > 1:
            lines.append("  - 复现路径: " + " -> ".join(report.path_chain))
        if report.error:
            lines.append(f"  - 异常: {report.error}")

        unmasked = report.unmasked_findings
        if unmasked:
            lines.append(
                f"  - 原文未脱敏 ({len(unmasked)} 条，去重 {report.unique_unmasked_count} 个): "
                f"{_type_counts_text(unmasked)}"
            )
            for sample in unmasked[:max_samples]:
                snippet_part = f" | 上下文: {sample.snippet}" if sample.snippet else ""
                lines.append(
                    f"      * @ {sample.location} | {sample.finding_type.label} {sample.redacted_value} "
                    f"[{sample.confidence.value}]{snippet_part}"
                )
            if len(unmasked) > max_samples:
                lines.append(f"      * ... 其余 {len(unmasked) - max_samples} 条已聚合省略")

        masked = report.masked_findings
        if masked:
            prefix_label = "批量弱脱敏（建议复核）" if report.is_bulk_masked else "原文已脱敏"
            lines.append(
                f"  - {prefix_label} ({len(masked)} 条，去重 {report.unique_masked_count} 个): "
                f"{_type_counts_text(masked)}"
            )
            if show_masked or report.is_bulk_masked:
                for sample in masked[:max_samples]:
                    snippet_part = f" | 上下文: {sample.snippet}" if sample.snippet else ""
                    lines.append(
                        f"      * @ {sample.location} | {sample.finding_type.label} {sample.redacted_value} "
                        f"[{sample.confidence.value}]{snippet_part}"
                    )
                if len(masked) > max_samples:
                    lines.append(
                        f"      * ... 其余 {len(masked) - max_samples} 条已脱敏样本已省略"
                    )

    if manual_items:
        lines.append("")
        lines.append("--- 高危待人工核验清单 ---")
        for item in manual_items:
            lines.append(f"  * [{item.manual_review_label}] {item.source}")
            if item.referrer:
                lines.append(f"      来源文章: {item.referrer}")
            if item.note:
                lines.append(f"      说明: {item.note}")

    return "\n".join(lines)


def render_markdown_report(
    result: ScanResult,
    *,
    show_masked: bool = False,
    max_samples: int = 10,
) -> str:
    """Render a strictly redacted Markdown audit report."""
    unmasked_by_type = result.unique_unmasked_by_type
    masked_by_type = result.unique_masked_by_type
    lines = [
        "# RuaSecBox 敏感信息泄露审计报告",
        "",
        "## 1. 总览与去重危害量化",
        "",
        "| 指标 | 数值 |",
        "| --- | --- |",
        f"| 扫描时间 | {result.scanned_at or '-'} |",
        f"| 本次检测范围 | {result.enabled_types_display} |",
        f"| 扫描来源总数 | {result.total_sources} |",
        f"| 高危来源 | {result.high_risk_sources} |",
        f"| 中危来源 | {result.medium_risk_sources} |",
        f"| 批量弱脱敏来源（≥50 个去重高价值字段） | {result.masked_bulk_sources} |",
        f"| 已脱敏安全来源 | {result.safe_masked_sources} |",
        f"| 解析失败来源 | {result.failed_sources} |",
        f"| 待人工核验线索 | {result.manual_review_count} |",
        f"| 未脱敏去重分布（按类型） | {_unique_by_type_text(unmasked_by_type)}（共 {result.unique_unmasked_total} 个 / 原始 {result.total_unmasked} 条） |",
        f"| 涉及未脱敏附件数 | {result.unmasked_attachment_sources} |",
        f"| 已脱敏去重分布（按类型） | {_unique_by_type_text(masked_by_type)}（共 {result.unique_masked_total} 个 / 原始 {result.total_masked} 条） |",
        "",
        "## 2. 来源明细",
        "",
    ]

    interesting = [
        r
        for r in result.sorted_reports
        if r.unmasked_count > 0 or r.masked_count > 0 or r.error
    ]
    if not interesting:
        lines.append("未发现敏感信息命中。")
    else:
        for report in interesting:
            lines.append(f"### {_risk_badge(report)} `{report.source}` (`{report.source_type}`)")
            lines.append("")
            if report.note:
                lines.append(f"- **链接/页面标题**: {report.note}")
            if report.referrer and report.referrer != report.source:
                lines.append(f"- **来源页面**: `{report.referrer}`")
            if report.status_code:
                lines.append(f"- **访问状态**: HTTP {report.status_code}（本次抓取未携带任何登录凭据）")
            if len(report.path_chain) > 1:
                lines.append(f"- **复现路径**: {' -> '.join(report.path_chain)}")
            if report.error:
                lines.append(f"- **异常信息**: `{report.error}`")
            unmasked = report.unmasked_findings
            masked = report.masked_findings
            if unmasked:
                lines.append(
                    f"- **原文未脱敏 ({len(unmasked)} 条，去重 {report.unique_unmasked_count} 个)**: "
                    f"{_type_counts_text(unmasked)}"
                )
            if masked:
                masked_prefix = "批量弱脱敏（建议复核）" if report.is_bulk_masked else "原文已脱敏"
                lines.append(
                    f"- **{masked_prefix} ({len(masked)} 条，去重 {report.unique_masked_count} 个)**: "
                    f"{_type_counts_text(masked)}"
                )

            samples: list[Finding] = list(unmasked[:max_samples])
            if (show_masked or report.is_bulk_masked) and masked:
                samples.extend(masked[:max_samples])

            if samples:
                lines.append("")
                lines.append("| 位置 | 类型 | 原文状态 | 脱敏值 | 置信度 | 脱敏上下文 |")
                lines.append("| --- | --- | --- | --- | --- | --- |")
                for item in samples:
                    safe_snippet = item.snippet.replace("|", "\\|")
                    safe_loc = item.location.replace("|", "\\|")
                    lines.append(
                        f"| {safe_loc} | {item.finding_type.label} | {item.mask_status.label} | "
                        f"`{item.redacted_value}` | {item.confidence.value} | {safe_snippet} |"
                    )
            lines.append("")

    manual_items = result.manual_review_reports
    if manual_items:
        lines.extend(
            [
                "",
                "## 3. 高危待人工核验清单",
                "",
                "| 核验类型 | 目标链接 | 来源文章 | 说明 |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in manual_items:
            safe_source = item.source.replace("|", "\\|")
            safe_ref = (item.referrer or "-").replace("|", "\\|")
            safe_note = (item.note or item.error or "-").replace("|", "\\|")
            lines.append(
                f"| {item.manual_review_label} | `{safe_source}` | `{safe_ref}` | {safe_note} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_markdown_from_payload(
    summary: dict[str, Any],
    reports: list[dict[str, Any]],
    *,
    show_masked: bool = False,
    max_samples: int = 10,
) -> str:
    """Render a strictly redacted Markdown report directly from a persisted dict payload."""
    unmasked_by_type = summary.get("unique_unmasked_by_type") or {}
    masked_by_type = summary.get("unique_masked_by_type") or {}
    lines = [
        "# RuaSecBox 敏感信息泄露审计报告",
        "",
        "## 1. 总览与去重危害量化",
        "",
        "| 指标 | 数值 |",
        "| --- | --- |",
        f"| 扫描时间 | {summary.get('scanned_at') or '-'} |",
        f"| 本次检测范围 | {summary.get('enabled_types_display') or '-'} |",
        f"| 扫描来源总数 | {summary.get('total_sources', 0)} |",
        f"| 高危来源 | {summary.get('high_risk_sources', 0)} |",
        f"| 中危来源 | {summary.get('medium_risk_sources', 0)} |",
        f"| 批量弱脱敏来源（≥50 个去重高价值字段） | {summary.get('masked_bulk_sources', 0)} |",
        f"| 已脱敏安全来源 | {summary.get('safe_masked_sources', 0)} |",
        f"| 解析失败来源 | {summary.get('failed_sources', 0)} |",
        f"| 待人工核验线索 | {summary.get('manual_review_count', 0)} |",
        f"| 未脱敏去重分布（按类型） | {_unique_by_type_text(unmasked_by_type)}（共 {summary.get('unique_unmasked_total', 0)} 个 / 原始 {summary.get('total_unmasked', 0)} 条） |",
        f"| 涉及未脱敏附件数 | {summary.get('unmasked_attachment_sources', 0)} |",
        f"| 已脱敏去重分布（按类型） | {_unique_by_type_text(masked_by_type)}（共 {summary.get('unique_masked_total', 0)} 个 / 原始 {summary.get('total_masked', 0)} 条） |",
        "",
        "## 2. 来源明细",
        "",
    ]

    interesting = [
        r
        for r in reports
        if (r.get("unmasked_count") or 0) > 0
        or (r.get("masked_count") or 0) > 0
        or r.get("error")
    ]
    if not interesting:
        lines.append("未发现敏感信息命中。")
    else:
        for report in interesting:
            risk = str(report.get("risk_level") or "")
            badge_text = (
                "[高危·组合/批量]"
                if risk == "high" and report.get("has_combo_leak")
                else f"[{_RISK_BADGES.get(risk, risk)}]"
            )
            lines.append(
                f"### {badge_text} `{report.get('source', '')}` (`{report.get('source_type', '')}`)"
            )
            lines.append("")
            if report.get("note"):
                lines.append(f"- **链接/页面标题**: {report['note']}")
            if report.get("referrer") and report.get("referrer") != report.get("source"):
                lines.append(f"- **来源页面**: `{report['referrer']}`")
            if report.get("status_code"):
                lines.append(
                    f"- **访问状态**: HTTP {report['status_code']}（本次抓取未携带任何登录凭据）"
                )
            chain = report.get("path_chain") or []
            if len(chain) > 1:
                lines.append(f"- **复现路径**: {' -> '.join(str(x) for x in chain)}")
            if report.get("error"):
                lines.append(f"- **异常信息**: `{report['error']}`")

            findings = report.get("findings") or []
            unmasked = [f for f in findings if f.get("mask_status") == "unmasked"]
            masked = [f for f in findings if f.get("mask_status") == "masked"]
            if unmasked:
                lines.append(
                    f"- **原文未脱敏 ({len(unmasked)} 条，去重 {report.get('unique_unmasked_count', len(unmasked))} 个)**"
                )
            if masked:
                is_bulk = bool(report.get("is_bulk_masked"))
                masked_prefix = "批量弱脱敏（建议复核）" if is_bulk else "原文已脱敏"
                lines.append(
                    f"- **{masked_prefix} ({len(masked)} 条，去重 {report.get('unique_masked_count', len(masked))} 个)**"
                )

            samples = list(unmasked[:max_samples])
            if (show_masked or report.get("is_bulk_masked")) and masked:
                samples.extend(masked[:max_samples])
            if samples:
                lines.append("")
                lines.append("| 位置 | 类型 | 原文状态 | 脱敏值 | 置信度 | 脱敏上下文 |")
                lines.append("| --- | --- | --- | --- | --- | --- |")
                for item in samples:
                    safe_snippet = str(item.get("snippet", "")).replace("|", "\\|")
                    safe_loc = str(item.get("location", "")).replace("|", "\\|")
                    lines.append(
                        f"| {safe_loc} | {item.get('finding_label', '')} | "
                        f"{item.get('mask_label', '')} | `{item.get('redacted_value', '')}` | "
                        f"{item.get('confidence', '')} | {safe_snippet} |"
                    )
            lines.append("")

    manual_items = [r for r in reports if r.get("manual_review_reason")]
    if manual_items:
        lines.extend(
            [
                "",
                "## 3. 高危待人工核验清单",
                "",
                "| 核验类型 | 目标链接 | 来源文章 | 说明 |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in manual_items:
            safe_source = str(item.get("source", "")).replace("|", "\\|")
            safe_ref = str(item.get("referrer") or "-").replace("|", "\\|")
            safe_note = str(item.get("note") or item.get("error") or "-").replace("|", "\\|")
            lines.append(
                f"| {item.get('manual_review_label', '')} | `{safe_source}` | `{safe_ref}` | {safe_note} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json_report(result: ScanResult) -> str:
    """Render a strictly redacted UTF-8 JSON report."""
    return json.dumps(result_to_dict(result), ensure_ascii=False, indent=2)
