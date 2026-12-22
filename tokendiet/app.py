"""Local HTTP API and the security checks around it."""

from __future__ import annotations

import base64
import hashlib
import re
import threading
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import TypeAdapter
from starlette.exceptions import HTTPException

from . import __version__, ignoregen
from .models import (
    BUDGETS, DATA_PRESET_MIN_TOKENS, DEFAULT_BUDGET, AppError, FileSkeleton, FileSkeletonRequest,
    IgnorePreview, IgnorePreviewRequest, IgnoreWriteRequest, IgnoreWriteResult, Limits, Meta,
    ProjectSkeleton, ProjectSkeletonRequest, ScanReport, ScanRequest,
)
from .scanner import CODE_SUFFIXES, Scanner, clean, decode, excluded_files, read_head, safe_path, suffix_of
from .skeleton import file_skeleton, project_skeleton
from .tokenizer import Tokenizer, create_tokenizer

STATIC = Path(__file__).parent / "static" / "index.html"
MAX_BODY = 2 * 1024 * 1024
_REPORT = TypeAdapter(ScanReport)


def error_response(
    status: int, code: str, message: str, details: dict | None = None
) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "details": details or {}}}, status)


def load_page(path: Path = STATIC) -> tuple[bytes, str]:
    """Page bytes and a CSP whose hashes match its inline script and style.

    Browsers normalize CRLF before hashing, so the page is normalized first.
    """
    html = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")

    def hashes(tag: str) -> str:
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S)
        digests = [base64.b64encode(hashlib.sha256(b.encode()).digest()).decode() for b in blocks]
        return " ".join(f"'sha256-{d}'" for d in digests) or "'none'"

    policy = "; ".join([
        "default-src 'none'", f"script-src {hashes('script')}", f"style-src {hashes('style')}",
        "connect-src 'self'", "img-src data:", "base-uri 'none'", "form-action 'none'",
        "frame-ancestors 'none'",
    ])
    return html.encode("utf-8"), policy


class Session:
    """State of one served project."""

    def __init__(self, root: Path, tokenizer: Tokenizer, limits: Limits) -> None:
        self.root = root.resolve()
        self.tokenizer = tokenizer
        self.limits = limits
        self.report: ScanReport | None = None
        self.scan_lock = threading.Lock()
        self.write_lock = threading.Lock()

    def scan(self) -> ScanReport:
        if not self.scan_lock.acquire(blocking=False):
            raise AppError(409, "scan_in_progress", "Сканирование уже идёт")
        try:
            self.report = Scanner(self.root, self.tokenizer, self.limits).scan()
            return self.report
        finally:
            self.scan_lock.release()

    def current(self, scan_id: str) -> ScanReport:
        report = self.report
        if report is None or report.scan_id != scan_id:
            raise AppError(409, "stale_scan", "Данные устарели: пересканируйте проект")
        return report

    def read(self, path: str) -> str:
        """Text of a scanned file. Links and paths outside the root are refused."""
        target = safe_path(self.root, path)
        try:
            data = read_head(target, self.limits.max_file_bytes + 1)
        except FileNotFoundError:
            raise AppError(404, "not_found", "Файл не найден") from None
        except PermissionError:
            raise AppError(403, "permission_denied", "Нет доступа к файлу") from None
        except OSError:
            raise AppError(404, "not_found", "Файл недоступен") from None
        if len(data) > self.limits.max_file_bytes:
            raise AppError(413, "payload_too_large", "Файл слишком большой для скелета")
        text, _ = decode(data)
        if text is None:
            raise AppError(404, "not_found", "Файл не является текстовым")
        return text


def create_app(
    root: Path, port: int, tokenizer: Tokenizer | None = None, limits: Limits | None = None
) -> FastAPI:
    session = Session(root, tokenizer or create_tokenizer(), limits or Limits())
    page, policy = load_page()
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    if port == 80:
        hosts |= {"127.0.0.1", "localhost"}
    origins = {f"http://{host}" for host in hosts}
    # The stock docs pages load scripts from a CDN.
    app = FastAPI(title="tokendiet", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.session = session

    def refuse(request: Request) -> JSONResponse | None:
        if request.headers.get("host", "").lower() not in hosts:
            return error_response(403, "forbidden_host", "Недопустимый заголовок Host")
        origin = request.headers.get("origin")
        if origin is not None and origin.lower() not in origins:
            return error_response(403, "forbidden_origin", "Запрос с чужого сайта отклонён")
        if request.url.path.startswith("/api/"):
            if request.headers.get("sec-fetch-site", "none") not in ("same-origin", "none"):
                return error_response(403, "forbidden_origin", "Запрос с чужого сайта отклонён")
        if request.method not in ("GET", "HEAD"):
            if request.headers.get("x-tokendiet-action") != "1":
                return error_response(
                    403, "missing_action_header", "Нужен заголовок X-Tokendiet-Action: 1"
                )
            kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
            if kind != "application/json":
                return error_response(422, "invalid_request", "Ожидается application/json")
            length = request.headers.get("content-length", "")
            if not length.isdecimal() or "transfer-encoding" in request.headers:  # chunked bodies would bypass the size limit
                return error_response(422, "invalid_request", "Нужен заголовок Content-Length")
            if int(length) > MAX_BODY:
                return error_response(413, "payload_too_large", "Слишком большой запрос")
        return None

    @app.middleware("http")
    async def guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = refuse(request)
        if response is None:
            try:
                response = await call_next(request)
            except Exception:  # details stay out of the response
                response = error_response(500, "internal", "Внутренняя ошибка")
        response.headers.update({
            "Content-Security-Policy": policy,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "no-store",
        })
        return response

    @app.exception_handler(AppError)
    async def on_app_error(_: Request, exc: AppError) -> JSONResponse:
        return error_response(exc.status, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def on_invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [".".join(str(p) for p in e["loc"]) for e in exc.errors()[:10]]
        return error_response(422, "invalid_request", "Некорректный запрос", {"fields": fields})

    @app.exception_handler(HTTPException)
    async def on_http(_: Request, exc: HTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return error_response(404, "not_found", "Не найдено")
        code = "invalid_request" if exc.status_code < 500 else "internal"
        return error_response(exc.status_code, code, "Запрос не поддерживается")

    @app.get("/")
    def index() -> HTMLResponse:
        return HTMLResponse(page)

    @app.get("/api/meta")
    def meta() -> Meta:
        return Meta(
            version=__version__, root_name=clean(session.root.name) or "/",
            token_mode=session.tokenizer.mode, token_mode_reason=session.tokenizer.reason,
            budgets=BUDGETS, default_budget=DEFAULT_BUDGET,
            data_preset_min_tokens=DATA_PRESET_MIN_TOKENS, limits=session.limits,
        )

    @app.post("/api/scan")
    def scan(_: ScanRequest) -> Response:
        # Serialized directly: validating tens of thousands of nodes twice is slow.
        return Response(_REPORT.dump_json(session.scan()), media_type="application/json")

    @app.post("/api/skeleton/file")
    def skeleton_file(request: FileSkeletonRequest) -> FileSkeleton:
        report = session.current(request.scan_id)
        safe_path(session.root, request.path)
        if not any(n.path == request.path and n.kind == "file" for n in report.nodes):
            raise AppError(404, "not_found", "Файла нет в текущем сканировании")
        text = session.read(request.path)
        return file_skeleton(request.path, text, session.tokenizer.count, request.docstrings)

    @app.post("/api/skeleton/project")
    def skeleton_project(request: ProjectSkeletonRequest) -> ProjectSkeleton:
        report = session.current(request.scan_id)
        gone = {n.path for n in excluded_files(report.nodes, request.selection)}
        kept = [
            n for n in report.nodes if n.kind == "file" and not n.covered_by and n.path not in gone
        ]
        code = [
            n.path for n in kept
            if n.language or n.category == "code" or (n.category == "test" and suffix_of(n.path) in CODE_SUFFIXES)
        ]

        def read(path: str) -> str | None:
            try:
                return session.read(path)
            except AppError:
                return None

        return project_skeleton(
            report.root_name, [n.path for n in kept], code, read, session.tokenizer.count,
            request.docstrings,
        )

    @app.post("/api/ignore/preview")
    def ignore_preview(request: IgnorePreviewRequest) -> IgnorePreview:
        report = session.current(request.scan_id)
        return ignoregen.plan(session.root, report, request.target, request.selection).preview

    @app.post("/api/ignore/write")
    def ignore_write(request: IgnoreWriteRequest) -> IgnoreWriteResult:
        report = session.current(request.scan_id)
        with session.write_lock:
            return ignoregen.write(session.root, report, request)

    return app
