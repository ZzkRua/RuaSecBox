"""Top-level CLI entrypoint for RuaSecBox."""

import argparse
import sys
import threading
import webbrowser

from werkzeug.serving import ThreadedWSGIServer

from ruasecbox import __version__
from ruasecbox.modules.leak import cli as leak_cli
from ruasecbox.modules.sqli import cli as sqli_cli


class _LocalServer(ThreadedWSGIServer):
    # Windows permits two live listeners on the same address with SO_REUSEADDR.
    allow_reuse_address = sys.platform != "win32"


def _handle_web(args: argparse.Namespace) -> int:
    """Launch the local RuaSecBox Web toolbox."""
    from ruasecbox.web import create_app

    app = create_app()
    try:
        server = _LocalServer(args.host, args.port, app)
    except SystemExit as exc:
        # Werkzeug closes its socket and exits when binding fails.
        if exc.code != 1:
            raise
        print(
            f"无法监听 {args.host}:{args.port}。请检查地址和端口。"
            "若已启动 RuaSecBox，请关闭旧窗口后再试，或用 --port 指定其他端口。",
            file=sys.stderr,
        )
        return 1

    with server:
        browser_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
        url = f"http://{browser_host}:{server.server_port}"
        print(f"RuaSecBox 工具箱已启动: {url} （按 Ctrl+C 停止）", flush=True)
        if not args.no_browser:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        server.serve_forever()
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ``ruasecbox`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="ruasecbox",
        description="RuaSecBox — 模块化 Web 安全实战 CLI 与本地工具箱",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<模块>")
    subparsers.required = True
    leak_cli.register_subparser(subparsers)
    sqli_cli.register_subparser(subparsers)

    web_parser = subparsers.add_parser(
        "web",
        help="启动本地 RuaSecBox 绿色工具箱网页台",
    )
    web_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="监听地址（默认: 127.0.0.1）",
    )
    web_parser.add_argument(
        "--port",
        type=int,
        default=5050,
        help="监听端口（默认: 5050）",
    )
    web_parser.add_argument(
        "--no-browser",
        action="store_true",
        help="启动后不自动打开浏览器",
    )
    web_parser.set_defaults(handler=_handle_web)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the selected module handler."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 1
    return int(handler(args))
