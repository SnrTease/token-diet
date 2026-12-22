"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import uvicorn

from . import __version__
from .app import create_app

HOST = "127.0.0.1"
FIRST_PORT = 7431
PORT_ATTEMPTS = 50


def bind(port: int | None) -> socket.socket:
    """Bind the loopback socket. An explicit port is never silently replaced."""
    candidates = [port] if port is not None else range(FIRST_PORT, FIRST_PORT + PORT_ATTEMPTS)
    for candidate in candidates:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # On Windows SO_REUSEADDR would let another process share the port.
        if sys.platform == "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, candidate))
            sock.listen(128)
            return sock
        except OSError:
            sock.close()
    if port is not None:
        raise SystemExit(f"tokendiet: порт {port} занят или недоступен")
    last = FIRST_PORT + PORT_ATTEMPTS - 1
    raise SystemExit(f"tokendiet: нет свободного порта в диапазоне {FIRST_PORT}-{last}")


def find_browser() -> str | None:
    """Chromium-based browser that supports ``--app`` windows."""
    if sys.platform == "win32":
        roots = [os.environ.get(k) for k in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
        for relative in (
            r"Microsoft\Edge\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
            r"Chromium\Application\chrome.exe",
        ):
            for root in roots:
                if root and (path := Path(root, relative)).is_file():
                    return str(path)
        return None
    if sys.platform == "darwin":
        for name in ("Google Chrome", "Microsoft Edge", "Chromium"):
            path = Path(f"/Applications/{name}.app/Contents/MacOS/{name}")
            if path.is_file():
                return str(path)
        return None
    names = ("microsoft-edge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
    return next((found for name in names if (found := shutil.which(name))), None)


def open_window(url: str, tab: bool) -> None:
    browser = None if tab else find_browser()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}", "--window-size=1200,760"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            return
        except OSError:
            pass
    webbrowser.open(url)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="tokendiet", description="Показывает, что занимает контекстное окно, и помогает это убрать."
    )
    parser.add_argument("path", nargs="?", default=".", help="папка проекта (по умолчанию текущая)")
    parser.add_argument("--port", type=int, help=f"порт; без флага первый свободный с {FIRST_PORT}")
    parser.add_argument("--no-open", action="store_true", help="не открывать окно")
    parser.add_argument("--tab", action="store_true", help="открыть вкладку вместо отдельного окна")
    parser.add_argument("--version", action="version", version=f"tokendiet {__version__}")
    args = parser.parse_args(argv)
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("порт должен быть от 1 до 65535")
    return args


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # legacy console code pages
    args = parse_args(argv)
    try:
        root = Path(args.path).resolve(strict=True)
    except (OSError, RuntimeError):
        print(f"tokendiet: папка не найдена: {args.path}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"tokendiet: это не папка: {args.path}", file=sys.stderr)
        return 2
    sock = bind(args.port)
    port = sock.getsockname()[1]
    url = f"http://{HOST}:{port}/"
    app = create_app(root, port)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, server_header=False))
    print(f"tokendiet {__version__}: {url}")
    print("Ctrl+C останавливает сервер. Закрытие окна его не останавливает.", flush=True)
    if not args.no_open:
        # The socket already listens, so an early request simply waits.
        threading.Thread(target=open_window, args=(url, args.tab), daemon=True).start()
    try:
        server.run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
