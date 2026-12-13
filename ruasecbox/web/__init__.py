"""Flask application factory for the RuaSecBox Web toolbox."""

import os
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, session

from ruasecbox import __version__
from ruasecbox.modules.leak import web as leak_web
from ruasecbox.modules.sqli import web as sqli_web
from ruasecbox.web.registry import ToolRegistry
from ruasecbox.web.tasks import ScanJobManager


def _ensure_csrf_token() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the modular RuaSecBox Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.update(
        SECRET_KEY=os.environ.get("RUASECBOX_SECRET") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=32 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)

    if "JOBS_STORAGE_DIR" in app.config:
        storage_dir = app.config["JOBS_STORAGE_DIR"]
    elif app.config.get("TESTING"):
        storage_dir = None
    else:
        storage_dir = Path(__file__).resolve().parents[2] / "data" / "jobs"

    registry = ToolRegistry()
    job_manager = ScanJobManager(storage_dir=storage_dir)
    app.extensions["tool_registry"] = registry
    app.extensions["job_manager"] = job_manager

    registry.register(leak_web.TOOL_META)
    app.register_blueprint(leak_web.bp)
    registry.register(sqli_web.TOOL_META)
    app.register_blueprint(sqli_web.bp)

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "csrf_token": _ensure_csrf_token(),
            "tools": registry.all(),
            "app_version": __version__,
        }

    @app.before_request
    def verify_csrf() -> tuple[Response, int] | None:
        if request.method in ("POST", "PUT", "DELETE"):
            expected = session.get("csrf_token", "")
            provided = (
                request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
                or ""
            )
            if (
                not expected
                or not provided
                or not secrets.compare_digest(str(expected), str(provided))
            ):
                return jsonify({"error": "CSRF 校验失败，请刷新页面后重试"}), 403
        return None

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:",
        )
        return response

    @app.get("/")
    def home() -> str:
        return render_template("home.html", active_tool="home")

    @app.get("/health")
    def health() -> Response:
        return jsonify({"status": "ok", "version": __version__})

    return app
