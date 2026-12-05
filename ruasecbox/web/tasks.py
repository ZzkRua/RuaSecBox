"""Thread-safe background job manager for long-running Web scans."""

import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from ruasecbox.core.models import (
    ALL_FINDING_TYPES,
    FindingType,
    MaskStatus,
    ScanResult,
    SourceReport,
    format_enabled_types_display,
)
from ruasecbox.core.reporter import report_to_dict, result_summary_dict, result_to_dict
from ruasecbox.modules.leak.web_scanner import ScanProgress

_SAFE_JOB_ID_RE = re.compile(r"^[0-9a-f]{6,32}$")

_RISK_SORT_ORDER = {
    "high": 0,
    "medium": 1,
    "masked_bulk": 2,
    "safe_masked": 3,
    "error": 4,
    "clean": 5,
}


def _is_interesting_report(report: SourceReport) -> bool:
    return (
        report.unmasked_count > 0
        or report.masked_count > 0
        or bool(report.error)
        or report.needs_manual_review
    )


def _is_interesting_dict(report: dict[str, Any]) -> bool:
    return (
        report.get("unmasked_count", 0) > 0
        or report.get("masked_count", 0) > 0
        or bool(report.get("error"))
        or bool(report.get("manual_review_reason"))
    )


def serialize_scan_result(
    result: ScanResult,
    *,
    compact: bool = False,
) -> dict[str, Any]:
    """Serialize a ``ScanResult`` into a strictly redacted JSON-safe dict."""
    data = result_to_dict(result)
    if compact:
        data["reports"] = [
            report for report in data["reports"] if _is_interesting_dict(report)
        ]
    return data


@dataclass
class ScanJob:
    """In-memory state of a single Web scan task."""

    job_id: str
    mode: str
    status: str = "running"
    completed: int = 0
    total: int = 0
    current_url: str = ""
    stage: str = "pending"
    error: str = ""
    created_at: float = field(default_factory=time.time)
    partial_reports: list[SourceReport] = field(default_factory=list)
    interesting_reports: list[SourceReport] = field(default_factory=list)
    total_sources: int = 0
    high_risk_sources: int = 0
    medium_risk_sources: int = 0
    masked_bulk_sources: int = 0
    safe_masked_sources: int = 0
    failed_sources: int = 0
    attachment_sources: int = 0
    unmasked_attachment_sources: int = 0
    empty_pdf_sources: int = 0
    manual_review_count: int = 0
    total_unmasked: int = 0
    total_masked: int = 0
    unique_unmasked_by_type: dict[str, set[str]] = field(
        default_factory=lambda: {"id_card": set(), "bank_card": set(), "phone": set()}
    )
    unique_masked_by_type: dict[str, set[str]] = field(
        default_factory=lambda: {"id_card": set(), "bank_card": set(), "phone": set()}
    )
    result: ScanResult | None = None
    qps: float = 4.0
    target_label: str = ""
    scanned_at: str = ""
    enabled_types_list: tuple[str, ...] = field(
        default_factory=lambda: tuple(t.value for t in ALL_FINDING_TYPES)
    )
    enabled_types_display: str = ""
    persisted_summary: dict[str, Any] | None = None
    persisted_reports: list[dict[str, Any]] | None = None
    rate_updater: Callable[[float], None] | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    pause_event: threading.Event = field(default_factory=threading.Event)


def _record_report_metrics(job: ScanJob, report: SourceReport) -> None:
    job.total_sources += 1
    risk = report.risk_level
    if risk == "high":
        job.high_risk_sources += 1
    elif risk == "medium":
        job.medium_risk_sources += 1
    elif risk == "masked_bulk":
        job.masked_bulk_sources += 1
    elif risk == "safe_masked":
        job.safe_masked_sources += 1
    if report.error:
        job.failed_sources += 1
    if report.source_type in ("pdf", "xlsx", "docx", "csv", "txt"):
        job.attachment_sources += 1
        if report.unmasked_count > 0:
            job.unmasked_attachment_sources += 1
    if report.source_type == "pdf" and report.empty_text:
        job.empty_pdf_sources += 1
    if report.needs_manual_review:
        job.manual_review_count += 1
    job.total_unmasked += report.unmasked_count
    job.total_masked += report.masked_count
    for item in report.findings:
        key = item.finding_type.value
        if item.mask_status is MaskStatus.UNMASKED:
            job.unique_unmasked_by_type.setdefault(key, set()).add(item.redacted_value)
        else:
            job.unique_masked_by_type.setdefault(key, set()).add(item.redacted_value)
    if _is_interesting_report(report):
        job.interesting_reports.append(report)


class ScanJobManager:
    """Thread-safe store managing bounded recent scan jobs with optional disk history."""

    def __init__(
        self,
        max_jobs: int = 20,
        *,
        storage_dir: str | Path | None = None,
    ) -> None:
        self._max_jobs = max(1, int(max_jobs))
        self._storage_dir = Path(storage_dir) if storage_dir is not None else None
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}
        self._order: list[str] = []
        if self._storage_dir is not None:
            self._storage_dir.mkdir(parents=True, exist_ok=True)
            self._load_persisted_jobs()

    def _job_file_path(self, job_id: str) -> Path | None:
        if self._storage_dir is None or not _SAFE_JOB_ID_RE.fullmatch(job_id):
            return None
        return self._storage_dir / f"{job_id}.json"

    def _delete_job_file(self, job_id: str) -> None:
        path = self._job_file_path(job_id)
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _load_persisted_jobs(self) -> None:
        if self._storage_dir is None:
            return
        loaded: list[ScanJob] = []
        for path in self._storage_dir.glob("*.json"):
            job_id = path.stem
            if not _SAFE_JOB_ID_RE.fullmatch(job_id):
                continue
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(raw, dict):
                continue
            res_obj = raw.get("result")
            if not isinstance(res_obj, dict):
                continue
            summary = res_obj.get("summary")
            reports = res_obj.get("reports")
            if not isinstance(summary, dict) or not isinstance(reports, list):
                continue
            unmasked_by = summary.get("unique_unmasked_by_type") or {}
            masked_by = summary.get("unique_masked_by_type") or {}
            job = ScanJob(
                job_id=job_id,
                mode=str(raw.get("mode") or "url"),
                status=str(raw.get("status") or "done"),
                completed=int(raw.get("completed") or 0),
                total=int(raw.get("total") or 0),
                current_url=str(raw.get("current_url") or ""),
                stage=str(raw.get("stage") or "done"),
                error=str(raw.get("error") or ""),
                created_at=float(raw.get("created_at") or path.stat().st_mtime),
                total_sources=int(summary.get("total_sources") or 0),
                high_risk_sources=int(summary.get("high_risk_sources") or 0),
                medium_risk_sources=int(summary.get("medium_risk_sources") or 0),
                masked_bulk_sources=int(summary.get("masked_bulk_sources") or 0),
                safe_masked_sources=int(summary.get("safe_masked_sources") or 0),
                failed_sources=int(summary.get("failed_sources") or 0),
                attachment_sources=int(summary.get("attachment_sources") or 0),
                unmasked_attachment_sources=int(
                    summary.get("unmasked_attachment_sources") or 0
                ),
                empty_pdf_sources=int(summary.get("empty_pdf_sources") or 0),
                manual_review_count=int(summary.get("manual_review_count") or 0),
                total_unmasked=int(summary.get("total_unmasked") or 0),
                total_masked=int(summary.get("total_masked") or 0),
                qps=float(raw.get("qps") or 4.0),
                target_label=str(raw.get("target_label") or ""),
                scanned_at=str(
                    raw.get("scanned_at") or summary.get("scanned_at") or ""
                ),
                enabled_types_display=str(
                    raw.get("enabled_types_display")
                    or summary.get("enabled_types_display")
                    or ""
                ),
                persisted_summary=summary,
                persisted_reports=reports,
            )
            # Keep deterministic counts in job unique buckets if needed for list_jobs
            for key in ("id_card", "bank_card", "phone"):
                cnt = int(unmasked_by.get(key) or 0)
                if cnt:
                    job.unique_unmasked_by_type[key] = {f"_p_{i}" for i in range(cnt)}
                mcnt = int(masked_by.get(key) or 0)
                if mcnt:
                    job.unique_masked_by_type[key] = {f"_m_{i}" for i in range(mcnt)}
            loaded.append(job)

        loaded.sort(key=lambda item: item.created_at)
        if len(loaded) > self._max_jobs:
            for stale in loaded[: len(loaded) - self._max_jobs]:
                self._delete_job_file(stale.job_id)
            loaded = loaded[-self._max_jobs :]
        for job in loaded:
            self._jobs[job.job_id] = job
            self._order.append(job.job_id)

    def _persist_snapshot(self, snap: dict[str, Any] | None) -> None:
        if self._storage_dir is None or snap is None:
            return
        if snap.get("result") is None:
            return
        job_id = str(snap.get("job_id") or "")
        path = self._job_file_path(job_id)
        if path is None:
            return
        tmp_path = path.with_suffix(".json.tmp")
        try:
            tmp_path.write_text(
                json.dumps(snap, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            os.replace(tmp_path, path)
        except OSError:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _prune_locked(self) -> None:
        while len(self._order) > self._max_jobs:
            oldest_id = self._order.pop(0)
            self._jobs.pop(oldest_id, None)
            self._delete_job_file(oldest_id)

    def store_completed_job(
        self,
        mode: str,
        result: ScanResult,
        *,
        target_label: str = "",
        enabled_types: Iterable[FindingType] | None = None,
    ) -> ScanJob:
        """Record an already-completed synchronous scan so exports & history work uniformly."""
        job_id = uuid.uuid4().hex[:12]
        resolved_types = (
            tuple(enabled_types)
            if enabled_types is not None
            else (result.enabled_types or ALL_FINDING_TYPES)
        )
        scanned_at = result.scanned_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        scope_display = (
            result.enabled_types_display
            if result.enabled_types
            else format_enabled_types_display(resolved_types)
        )
        job = ScanJob(
            job_id=job_id,
            mode=mode,
            status="done",
            completed=result.total_sources,
            total=result.total_sources,
            stage="done",
            partial_reports=list(result.reports),
            result=result,
            target_label=target_label,
            scanned_at=scanned_at,
            enabled_types_list=tuple(t.value for t in resolved_types),
            enabled_types_display=scope_display,
        )
        for report in result.reports:
            _record_report_metrics(job, report)
        with self._lock:
            self._jobs[job_id] = job
            self._order.append(job_id)
            self._prune_locked()
        self._persist_snapshot(self.snapshot(job_id))
        return job

    def start_job(
        self,
        mode: str,
        runner: Callable[
            [
                Callable[[ScanProgress], None],
                Callable[[SourceReport], None],
                threading.Event,
                threading.Event,
                Callable[[Callable[[float], None]], None],
            ],
            ScanResult,
        ],
        *,
        initial_qps: float = 4.0,
        target_label: str = "",
        enabled_types: Iterable[FindingType] | None = None,
    ) -> ScanJob:
        """Launch a background scan thread with live progress, pause, and cancel."""
        job_id = uuid.uuid4().hex[:12]
        resolved_types = tuple(enabled_types) if enabled_types is not None else ALL_FINDING_TYPES
        scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        job = ScanJob(
            job_id=job_id,
            mode=mode,
            status="running",
            stage="starting",
            qps=max(0.0, float(initial_qps)),
            target_label=target_label,
            scanned_at=scanned_at,
            enabled_types_list=tuple(t.value for t in resolved_types),
            enabled_types_display=format_enabled_types_display(resolved_types),
        )
        with self._lock:
            self._jobs[job_id] = job
            self._order.append(job_id)
            self._prune_locked()

        def on_progress(progress: ScanProgress) -> None:
            with self._lock:
                job.completed = progress.completed
                job.total = progress.total
                job.current_url = progress.current_url
                if not job.pause_event.is_set():
                    job.stage = progress.stage

        def on_report(report: SourceReport) -> None:
            with self._lock:
                job.partial_reports.append(report)
                _record_report_metrics(job, report)

        def on_rate_updater(updater: Callable[[float], None]) -> None:
            with self._lock:
                job.rate_updater = updater
                current_qps = job.qps
            updater(current_qps)

        def worker() -> None:
            try:
                result = runner(
                    on_progress,
                    on_report,
                    job.cancel_event,
                    job.pause_event,
                    on_rate_updater,
                )
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    job.status = "error"
                    job.stage = "error"
                    job.error = str(exc)
                return

            with self._lock:
                job.result = result
                if result.scanned_at:
                    job.scanned_at = result.scanned_at
                if result.enabled_types:
                    job.enabled_types_display = result.enabled_types_display
                    job.enabled_types_list = tuple(t.value for t in result.enabled_types)
                job.pause_event.clear()
                if job.cancel_event.is_set():
                    job.status = "cancelled"
                    job.stage = "cancelled"
                else:
                    job.status = "done"
                    job.stage = "done"

            self._persist_snapshot(self.snapshot(job_id))

        thread = threading.Thread(target=worker, daemon=True, name=f"ruasecbox-{job_id}")
        thread.start()
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def current_result(self, job_id: str) -> ScanResult | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job.result is not None:
                return job.result
            if job.partial_reports:
                return ScanResult(
                    reports=tuple(job.partial_reports),
                    scanned_at=job.scanned_at,
                )
            return None

    def export_payload(self, job_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
        """Return ``(summary, reports)`` suitable for Markdown/JSON export of any job."""
        snap = self.snapshot(job_id)
        if snap is None or snap.get("result") is None:
            return None
        res = snap["result"]
        return res.get("summary") or {}, res.get("reports") or []

    def list_jobs(self) -> list[dict[str, Any]]:
        """List recent jobs newest-first for the Web history bar."""
        with self._lock:
            ordered = [
                self._jobs[jid]
                for jid in reversed(self._order)
                if jid in self._jobs
            ]
            items: list[dict[str, Any]] = []
            for job in ordered:
                unique_total = sum(len(v) for v in job.unique_unmasked_by_type.values())
                items.append(
                    {
                        "job_id": job.job_id,
                        "mode": job.mode,
                        "target_label": job.target_label or job.mode,
                        "status": job.status,
                        "scanned_at": job.scanned_at,
                        "created_at": job.created_at,
                        "enabled_types_display": job.enabled_types_display,
                        "total_sources": job.total_sources,
                        "total_unmasked": job.total_unmasked,
                        "unique_unmasked_total": unique_total,
                        "masked_bulk_sources": job.masked_bulk_sources,
                        "manual_review_count": job.manual_review_count,
                    }
                )
            return items

    def clear_history(self) -> int:
        """Delete finished/cancelled/restored history jobs from memory and disk."""
        removed = 0
        with self._lock:
            keep_order: list[str] = []
            for jid in self._order:
                job = self._jobs.get(jid)
                if job is None:
                    continue
                if job.status in ("running", "paused"):
                    keep_order.append(jid)
                else:
                    self._jobs.pop(jid, None)
                    self._delete_job_file(jid)
                    removed += 1
            self._order = keep_order
        return removed

    def pause(self, job_id: str) -> str | None:
        """Pause a running job. Returns new status, '' if non-pausable, or None if missing."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job.status not in ("running", "paused"):
                return ""
            job.pause_event.set()
            job.status = "paused"
            job.stage = "paused"
            return job.status

    def resume(
        self,
        job_id: str,
        *,
        qps: float | None = None,
    ) -> str | None:
        """Resume a paused job (optionally updating QPS). Returns status, '', or None."""
        updater: Callable[[float], None] | None = None
        target_qps: float = 0.0
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if job.status not in ("paused", "running"):
                return ""
            if qps is not None:
                job.qps = max(0.0, float(qps))
                updater = job.rate_updater
                target_qps = job.qps
            job.pause_event.clear()
            job.status = "running"
            job.stage = "fetching_page"
            new_status = job.status

        if updater is not None:
            updater(target_qps)
        return new_status

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            job.cancel_event.set()
            job.pause_event.clear()
            return True

    def snapshot(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job_meta = {
                "job_id": job.job_id,
                "mode": job.mode,
                "status": job.status,
                "completed": job.completed,
                "total": job.total,
                "current_url": job.current_url,
                "stage": job.stage,
                "error": job.error,
                "qps": job.qps,
                "created_at": job.created_at,
                "target_label": job.target_label,
                "scanned_at": job.scanned_at,
                "enabled_types_display": job.enabled_types_display,
            }
            persisted_summary = job.persisted_summary
            persisted_reports = job.persisted_reports
            final_result = job.result
            total_sources = job.total_sources
            unmasked_counts_by_type = {
                k: len(v) for k, v in job.unique_unmasked_by_type.items()
            }
            masked_counts_by_type = {
                k: len(v) for k, v in job.unique_masked_by_type.items()
            }
            summary_copy = {
                "scanned_at": job.scanned_at,
                "enabled_types": list(job.enabled_types_list),
                "enabled_types_display": job.enabled_types_display,
                "total_sources": job.total_sources,
                "high_risk_sources": job.high_risk_sources,
                "medium_risk_sources": job.medium_risk_sources,
                "masked_bulk_sources": job.masked_bulk_sources,
                "safe_masked_sources": job.safe_masked_sources,
                "failed_sources": job.failed_sources,
                "attachment_sources": job.attachment_sources,
                "unmasked_attachment_sources": job.unmasked_attachment_sources,
                "empty_pdf_sources": job.empty_pdf_sources,
                "manual_review_count": job.manual_review_count,
                "total_unmasked": job.total_unmasked,
                "total_masked": job.total_masked,
                "unique_unmasked_total": sum(unmasked_counts_by_type.values()),
                "unique_masked_total": sum(masked_counts_by_type.values()),
                "unique_unmasked_by_type": unmasked_counts_by_type,
                "unique_masked_by_type": masked_counts_by_type,
            }
            interesting_copy = list(job.interesting_reports)

        # Sort & serialize strictly outside self._lock to prevent lock contention.
        if persisted_summary is not None:
            result_payload: dict[str, Any] | None = {
                "summary": dict(persisted_summary),
                "reports": list(persisted_reports or []),
            }
        elif final_result is not None:
            summary_dict = result_summary_dict(final_result)
            if not summary_dict.get("scanned_at") and job_meta["scanned_at"]:
                summary_dict["scanned_at"] = job_meta["scanned_at"]
            if not final_result.enabled_types and job_meta["enabled_types_display"]:
                summary_dict["enabled_types_display"] = job_meta["enabled_types_display"]
            result_payload = {
                "summary": summary_dict,
                "reports": [
                    report_to_dict(r)
                    for r in final_result.sorted_reports
                    if _is_interesting_report(r)
                ],
            }
        elif total_sources > 0:
            sorted_interesting = sorted(
                interesting_copy,
                key=lambda r: (
                    _RISK_SORT_ORDER.get(r.risk_level, 99),
                    -r.unmasked_count,
                    r.source,
                ),
            )
            result_payload = {
                "summary": summary_copy,
                "reports": [report_to_dict(r) for r in sorted_interesting],
            }
        else:
            result_payload = None

        job_meta["result"] = result_payload
        return job_meta
