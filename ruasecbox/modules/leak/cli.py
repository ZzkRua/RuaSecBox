"""CLI subcommands for the ``leak`` module."""

import argparse
import sys
from pathlib import Path

from ruasecbox.core.models import FindingType, ScanResult
from ruasecbox.core.reporter import (
    format_terminal_summary,
    render_json_report,
    render_markdown_report,
)
from ruasecbox.modules.leak.scanner import scan_local_path
from ruasecbox.modules.leak.validators import inspect_single_value
from ruasecbox.modules.leak.web_scanner import load_urls_from_file, scan_urls


def _parse_cli_types(raw: str) -> list[FindingType] | None:
    cleaned = raw.strip().lower()
    if not cleaned or cleaned == "all":
        return None
    mapping = {
        "id_card": FindingType.ID_CARD,
        "phone": FindingType.PHONE,
        "bank_card": FindingType.BANK_CARD,
    }
    selected: list[FindingType] = []
    for item in cleaned.split(","):
        tok = item.strip()
        if tok in mapping and mapping[tok] not in selected:
            selected.append(mapping[tok])
    return selected or None


def _emit_scan_result(result: ScanResult, args: argparse.Namespace) -> int:
    if args.format == "json":
        rendered = render_json_report(result)
    elif args.format == "markdown":
        rendered = render_markdown_report(result, show_masked=args.show_masked)
    else:
        rendered = format_terminal_summary(result, show_masked=args.show_masked)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"报告已写入: {out_path}")
    else:
        print(rendered)
    return 0


def _handle_check(args: argparse.Namespace) -> int:
    """Validate a single candidate value and print only redacted output."""
    findings = inspect_single_value(args.value)
    if not findings:
        print("[未命中] 未识别为有效或已脱敏的身份证号 / 手机号 / 银行卡号")
        return 0

    for item in findings:
        print(
            f"[{item.mask_status.label}] {item.finding_type.label}: "
            f"{item.redacted_value} (置信度: {item.confidence.value})"
        )
    return 0


def _handle_local(args: argparse.Namespace) -> int:
    """Scan a local file or directory and emit aggregated redacted results."""
    result = scan_local_path(
        args.path,
        max_file_size_mb=args.max_size_mb,
        enabled_types=_parse_cli_types(args.types),
    )
    return _emit_scan_result(result, args)


def _handle_url(args: argparse.Namespace) -> int:
    """Scan authorized URLs and their attachments strictly in memory."""
    seed_urls: list[str] = list(args.urls or [])
    if args.file:
        try:
            seed_urls.extend(load_urls_from_file(args.file))
        except OSError as exc:
            print(f"读取 URL 列表文件失败: {exc}", file=sys.stderr)
            return 2

    if not any(u.strip() for u in seed_urls):
        print("错误: 请至少提供一个目标 URL 或通过 --file 指定 URL 列表。", file=sys.stderr)
        return 2

    allowed_hosts = None
    if args.allow_host:
        allowed_hosts = [
            host.strip() for host in args.allow_host.split(",") if host.strip()
        ]

    result = scan_urls(
        seed_urls,
        allowed_hosts=allowed_hosts,
        allow_subdomains=args.allow_subdomains,
        max_depth=args.depth,
        max_pages=args.max_pages,
        max_attachments=args.max_attachments,
        max_pagination_pages=args.max_pagination,
        rate_limit_qps=args.qps,
        max_file_size_mb=args.max_size_mb,
        timeout=args.timeout,
        enabled_types=_parse_cli_types(args.types),
        use_sitemap=args.sitemap,
    )
    return _emit_scan_result(result, args)


def _add_report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--show-masked",
        action="store_true",
        help="在报告中展开显示已脱敏样本明细",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="输出格式（默认: text）",
    )
    parser.add_argument(
        "--output",
        help="将报告写入指定文件路径（UTF-8 编码）",
    )
    parser.add_argument(
        "--max-size-mb",
        type=float,
        default=10.0,
        help="单文件或单响应体积上限（单位 MB，默认: 10.0）",
    )
    parser.add_argument(
        "--types",
        default="all",
        help="检测类型（逗号分隔 id_card,phone,bank_card 或 all，默认: all）",
    )


def register_subparser(subparsers: argparse._SubParsersAction) -> None:
    """Register ``ruasecbox leak`` and its child commands."""
    leak_parser = subparsers.add_parser(
        "leak",
        help="敏感信息泄露审计模块（身份证号 / 手机号 / 银行卡号）",
        description="对候选字段、本地文档或授权公开网页中的敏感信息进行脱敏审计。",
    )
    leak_subparsers = leak_parser.add_subparsers(dest="leak_command", metavar="<子命令>")
    leak_subparsers.required = True

    check_parser = leak_subparsers.add_parser(
        "check",
        help="校验单条候选字符串（强制脱敏输出并标注原文是否已脱敏）",
    )
    check_parser.add_argument("value", help="待校验的候选字符串")
    check_parser.set_defaults(handler=_handle_check)

    local_parser = leak_subparsers.add_parser(
        "local",
        help="扫描本地文件或目录（支持 .txt/.csv/.html/.xlsx/.docx/文本型 .pdf）",
    )
    local_parser.add_argument("path", help="待扫描的本地文件或目录路径")
    _add_report_arguments(local_parser)
    local_parser.set_defaults(handler=_handle_local)

    url_parser = leak_subparsers.add_parser(
        "url",
        help="扫描授权域名/网页正文及无后缀附件（优先发现公示栏目、白名单锁域、内存解析）",
    )
    url_parser.add_argument(
        "urls",
        nargs="*",
        help="授权目标主域名或 URL（如 example.edu.cn 或完整网址，可传多个）",
    )
    url_parser.add_argument(
        "-f",
        "--file",
        help="包含目标 URL 的文本文件路径（每行一条，# 开头为注释）",
    )
    url_parser.add_argument(
        "--allow-host",
        help="显式授权域名白名单（逗号分隔；默认仅限输入 URL 的主机名）",
    )
    url_parser.add_argument(
        "--allow-subdomains",
        action="store_true",
        help="允许匹配授权域名的子域名",
    )
    url_parser.add_argument(
        "--depth",
        type=int,
        default=0,
        help="同域页面跟进深度（支持填主域名自动发现，常规整站发现建议设为 3～4）",
    )
    url_parser.add_argument(
        "--sitemap",
        action="store_true",
        help="自动读取目标站点 robots.txt / sitemap.xml 补充发现入口",
    )
    url_parser.add_argument(
        "--max-pages",
        type=int,
        default=30,
        help="单次扫描最多抓取页面数（默认: 30）",
    )
    url_parser.add_argument(
        "--max-attachments",
        type=int,
        default=50,
        help="单次扫描最多解析附件数（默认: 50）",
    )
    url_parser.add_argument(
        "--max-pagination",
        type=int,
        default=15,
        help="单栏目最多翻页数（默认: 15；0 表示不限）",
    )
    url_parser.add_argument(
        "--qps",
        type=float,
        default=1.5,
        help="每秒最大请求频率（默认: 1.5；0 表示不限速）",
    )
    url_parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="单次 HTTP 请求超时秒数（默认: 10.0）",
    )
    _add_report_arguments(url_parser)
    url_parser.set_defaults(handler=_handle_url)
