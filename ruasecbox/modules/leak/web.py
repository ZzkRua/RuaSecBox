"""Flask blueprint for the ``敏感信息泄露审计`` Web tool panel."""

from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from ruasecbox.core.models import ALL_FINDING_TYPES, FindingType, ScanResult, SourceReport
from ruasecbox.core.reporter import (
    render_json_report,
    render_markdown_from_payload,
    render_markdown_report,
)
from ruasecbox.modules.leak.scanner import scan_bytes, scan_local_path
from ruasecbox.modules.leak.validators import inspect_single_value
from ruasecbox.modules.leak.web_scanner import normalize_target_input, scan_urls
from ruasecbox.web.registry import ToolMeta
from ruasecbox.web.tasks import ScanJobManager

TOOL_META = ToolMeta(
    slug="leak",
    name="敏感信息泄露审计",
    category="信息泄露排查",
    summary=(
        "支持输入高校主域名自动发现公示文章与无后缀附件，或扫描本地办公文档；"
        "检测身份证号、手机号和银行卡号，强制脱敏输出并标注原文是否已脱敏。"
    ),
    endpoint="leak_web.index",
    badge="V1.4",
)

bp = Blueprint("leak_web", __name__, url_prefix="/tools/leak")


def _job_manager() -> ScanJobManager:
    return current_app.extensions["job_manager"]


def _clamp_float(raw: Any, default: float, min_val: float, max_val: float) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, val))


def _clamp_int(raw: Any, default: int, min_val: int, max_val: int) -> int:
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, val))


def _parse_enabled_types(raw: Any) -> list[FindingType] | None:
    """Parse optional ``enabled_types`` list or CSV string; None means all types."""
    if raw is None:
        return None
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, list):
        parts = [str(p).strip().lower() for p in raw if str(p).strip()]
    else:
        return []

    mapping = {
        "id_card": FindingType.ID_CARD,
        "phone": FindingType.PHONE,
        "bank_card": FindingType.BANK_CARD,
    }
    selected: list[FindingType] = []
    for part in parts:
        ftype = mapping.get(part)
        if ftype is not None and ftype not in selected:
            selected.append(ftype)
    return selected


@bp.get("/")
def index() -> str:
    return render_template("leak.html", active_tool="leak")


@bp.post("/api/check")
def api_check() -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True) or {}
    value = str(payload.get("value", ""))
    if not value.strip():
        return jsonify({"error": "请输入待校验的候选字符串"}), 400

    findings = inspect_single_value(value)
    return jsonify(
        {
            "findings": [
                {
                    "finding_type": item.finding_type.value,
                    "finding_label": item.finding_type.label,
                    "mask_status": item.mask_status.value,
                    "mask_label": item.mask_status.label,
                    "confidence": item.confidence.value,
                    "redacted_value": item.redacted_value,
                    "reason": item.reason,
                }
                for item in findings
            ]
        }
    )


@bp.post("/api/scan-local")
def api_scan_local() -> tuple[Response, int] | Response:
    uploaded_files = [
        file_obj
        for file_obj in request.files.getlist("files")
        if file_obj and file_obj.filename
    ]

    if uploaded_files:
        raw_types = request.form.get("enabled_types")
        enabled_types = _parse_enabled_types(raw_types)
        if enabled_types is not None and len(enabled_types) == 0:
            return jsonify({"error": "请至少勾选一种敏感信息检测类型"}), 400

        max_size_mb = _clamp_float(
            request.form.get("max_size_mb"), 10.0, 0.1, 50.0
        )
        max_bytes = max(1, int(max_size_mb * 1024 * 1024))
        reports: list[SourceReport] = []
        for file_obj in uploaded_files:
            safe_name = Path(file_obj.filename.replace("\\", "/")).name or "upload"
            data = file_obj.read()
            if len(data) > max_bytes:
                ext = Path(safe_name).suffix.lstrip(".").lower() or "unknown"
                reports.append(
                    SourceReport(
                        source=safe_name,
                        source_type=ext,
                        error=f"文件体积超过上限 ({max_size_mb:g} MB)",
                    )
                )
                continue
            reports.append(
                scan_bytes(
                    data,
                    source=safe_name,
                    filename=safe_name,
                    enabled_types=enabled_types,
                )
            )

        resolved_types = tuple(enabled_types) if enabled_types is not None else ALL_FINDING_TYPES
        result = ScanResult(
            reports=tuple(reports),
            scanned_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            enabled_types=resolved_types,
        )
        if len(uploaded_files) == 1:
            target_label = Path(uploaded_files[0].filename.replace("\\", "/")).name or "本地上传"
        else:
            target_label = f"本地上传 ({len(uploaded_files)} 个文件)"
        job = _job_manager().store_completed_job(
            "local-upload",
            result,
            target_label=target_label,
            enabled_types=resolved_types,
        )
        return jsonify(_job_manager().snapshot(job.job_id))

    payload = request.get_json(silent=True) or request.form
    target_path = str(payload.get("path", "")).strip()
    if not target_path:
        return jsonify({"error": "请先选择待扫描文件或输入本地文件/目录路径"}), 400

    enabled_types = _parse_enabled_types(payload.get("enabled_types"))
    if enabled_types is not None and len(enabled_types) == 0:
        return jsonify({"error": "请至少勾选一种敏感信息检测类型"}), 400

    max_size_mb = _clamp_float(payload.get("max_size_mb"), 10.0, 0.1, 50.0)
    result = scan_local_path(
        target_path,
        max_file_size_mb=max_size_mb,
        enabled_types=enabled_types,
    )
    path_label = Path(target_path).name or target_path
    job = _job_manager().store_completed_job(
        "local-path",
        result,
        target_label=path_label,
        enabled_types=enabled_types,
    )
    return jsonify(_job_manager().snapshot(job.job_id))


@bp.post("/api/scan-url")
def api_scan_url() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    raw_urls = payload.get("urls", [])
    if isinstance(raw_urls, str):
        candidates = raw_urls.splitlines()
    elif isinstance(raw_urls, list):
        candidates = [str(item) for item in raw_urls]
    else:
        candidates = []

    raw_targets = [
        line.strip()
        for line in candidates
        if line.strip() and not line.strip().startswith("#")
    ]
    valid_targets = [
        target for target in raw_targets if normalize_target_input(target)
    ]
    if not valid_targets:
        return (
            jsonify(
                {
                    "error": "请输入至少一个有效的授权主域名（如 example.edu.cn）或 http(s) 网址"
                }
            ),
            400,
        )

    raw_hosts = payload.get("allowed_hosts")
    allowed_hosts: list[str] | None = None
    if isinstance(raw_hosts, str):
        parsed_hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
        allowed_hosts = parsed_hosts or None
    elif isinstance(raw_hosts, list):
        parsed_hosts = [str(h).strip() for h in raw_hosts if str(h).strip()]
        allowed_hosts = parsed_hosts or None

    enabled_types = _parse_enabled_types(payload.get("enabled_types"))
    if enabled_types is not None and len(enabled_types) == 0:
        return jsonify({"error": "请至少勾选一种敏感信息检测类型"}), 400

    allow_subdomains = bool(payload.get("allow_subdomains", True))
    use_sitemap = bool(payload.get("use_sitemap", True))
    depth = _clamp_int(payload.get("depth"), 4, 0, 8)
    max_pages = _clamp_int(payload.get("max_pages"), 80, 0, 5000)
    max_pagination_pages = _clamp_int(payload.get("max_pagination_pages"), 15, 0, 500)
    if payload.get("max_attachments") is None:
        max_attachments = 0 if max_pages == 0 else min(10000, max(150, max_pages * 2))
    else:
        max_attachments = _clamp_int(payload.get("max_attachments"), 150, 0, 10000)
    qps = _clamp_float(payload.get("qps"), 4.0, 0.0, 10.0)
    max_size_mb = _clamp_float(payload.get("max_size_mb"), 10.0, 0.1, 50.0)
    timeout = _clamp_float(payload.get("timeout"), 10.0, 1.0, 60.0)

    def runner(
        on_progress: Any,
        on_report: Any,
        cancel_event: Any,
        pause_event: Any,
        on_rate_updater: Any,
    ) -> ScanResult:
        return scan_urls(
            valid_targets,
            allowed_hosts=allowed_hosts,
            allow_subdomains=allow_subdomains,
            max_depth=depth,
            max_pages=max_pages,
            max_attachments=max_attachments,
            max_pagination_pages=max_pagination_pages,
            rate_limit_qps=qps,
            max_file_size_mb=max_size_mb,
            timeout=timeout,
            enabled_types=enabled_types,
            use_sitemap=use_sitemap,
            progress_callback=on_progress,
            report_callback=on_report,
            cancel_event=cancel_event,
            pause_event=pause_event,
            client_callback=lambda client: on_rate_updater(client.set_rate_limit),
        )

    target_label = (
        valid_targets[0]
        if len(valid_targets) == 1
        else f"{valid_targets[0]} 等 {len(valid_targets)} 项"
    )
    job = _job_manager().start_job(
        "url",
        runner,
        initial_qps=qps,
        target_label=target_label,
        enabled_types=enabled_types,
    )
    return jsonify({"job_id": job.job_id, "status": job.status}), 202


@bp.get("/api/jobs")
def api_jobs_list() -> Response:
    return jsonify({"jobs": _job_manager().list_jobs()})


@bp.post("/api/jobs/clear")
def api_jobs_clear() -> Response:
    cleared = _job_manager().clear_history()
    return jsonify({"ok": True, "cleared": cleared})


@bp.get("/api/jobs/<job_id>")
def api_job_status(job_id: str) -> tuple[Response, int] | Response:
    snapshot = _job_manager().snapshot(job_id)
    if snapshot is None:
        return jsonify({"error": "未找到对应的扫描任务"}), 404
    return jsonify(snapshot)


@bp.post("/api/jobs/<job_id>/pause")
def api_job_pause(job_id: str) -> tuple[Response, int] | Response:
    status = _job_manager().pause(job_id)
    if status is None:
        return jsonify({"error": "未找到对应的扫描任务"}), 404
    if not status:
        return jsonify({"error": "当前任务状态不支持暂停"}), 409
    return jsonify({"ok": True, "job_id": job_id, "status": status})


@bp.post("/api/jobs/<job_id>/resume")
def api_job_resume(job_id: str) -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True) or {}
    new_qps: float | None = None
    if isinstance(payload, dict) and payload.get("qps") is not None:
        new_qps = _clamp_float(payload.get("qps"), 4.0, 0.0, 10.0)
    manager = _job_manager()
    status = manager.resume(job_id, qps=new_qps)
    if status is None:
        return jsonify({"error": "未找到对应的扫描任务"}), 404
    if not status:
        return jsonify({"error": "当前任务状态不支持继续"}), 409
    job = manager.get(job_id)
    return jsonify(
        {
            "ok": True,
            "job_id": job_id,
            "status": status,
            "qps": job.qps if job is not None else new_qps,
        }
    )


@bp.post("/api/jobs/<job_id>/cancel")
def api_job_cancel(job_id: str) -> tuple[Response, int] | Response:
    if not _job_manager().cancel(job_id):
        return jsonify({"error": "未找到对应的扫描任务"}), 404
    return jsonify({"ok": True, "job_id": job_id})


@bp.get("/api/jobs/<job_id>/export")
def api_job_export(job_id: str) -> tuple[Response, int] | Response:
    fmt = request.args.get("format", "markdown").strip().lower()
    show_masked = request.args.get("show_masked", "0").strip().lower() in (
        "1",
        "true",
        "yes",
    )

    manager = _job_manager()
    result = manager.current_result(job_id)
    if result is not None:
        if fmt == "json":
            content = render_json_report(result)
            return Response(
                content,
                mimetype="application/json; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="ruasecbox-leak-report.json"'
                },
            )
        content = render_markdown_report(result, show_masked=show_masked)
        return Response(
            content,
            mimetype="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="ruasecbox-leak-report.md"'
            },
        )

    payload = manager.export_payload(job_id)
    if payload is None:
        return jsonify({"error": "扫描任务不存在或尚未产生结果"}), 404
    summary, reports = payload
    if fmt == "json":
        import json as _json

        content = _json.dumps(
            {"summary": summary, "reports": reports},
            ensure_ascii=False,
            indent=2,
        )
        return Response(
            content,
            mimetype="application/json; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="ruasecbox-leak-report.json"'
            },
        )

    content = render_markdown_from_payload(summary, reports, show_masked=show_masked)
    return Response(
        content,
        mimetype="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="ruasecbox-leak-report.md"'
        },
    )
