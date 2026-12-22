"""Pydantic schemas shared by the API and the core modules."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Category = Literal[
    "code", "config", "docs", "lockfile", "bundle", "data", "log", "test", "binary"
]
Preset = Literal["lockfiles", "bundles", "logs", "data", "tests", "binaries"]
IgnoreFile = Literal[".gitignore", ".claudeignore", ".cursorignore"]
Target = Literal[".claudeignore", ".cursorignore"]
TokenMode = Literal["approx", "tiktoken"]
TokenMethod = Literal["approx", "tiktoken", "size_estimate", "none"]
Accuracy = Literal["ast", "heuristic", "unsupported"]

PRESET_CATEGORY: dict[str, str] = {
    "lockfiles": "lockfile",
    "bundles": "bundle",
    "logs": "log",
    "data": "data",
    "tests": "test",
    "binaries": "binary",
}
DATA_PRESET_MIN_TOKENS = 5_000
BUDGETS = [32_000, 128_000, 200_000, 1_000_000]
DEFAULT_BUDGET = 200_000


class AppError(Exception):
    """Expected failure that maps to the unified API error format."""

    def __init__(
        self, status: int, code: str, message: str, details: dict[str, Any] | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- meta -------------------------------------------------------------------


class Limits(BaseModel):
    max_files: int = 50_000
    max_file_bytes: int = 2 * 1024 * 1024
    max_total_read_bytes: int = 512 * 1024 * 1024
    max_depth: int = 64


class Meta(BaseModel):
    version: str
    root_name: str
    token_mode: TokenMode
    token_mode_reason: str
    budgets: list[int]
    default_budget: int
    data_preset_min_tokens: int
    limits: Limits


# --- scan -------------------------------------------------------------------


class Node(BaseModel):
    id: int
    parent: int | None
    name: str
    path: str
    kind: Literal["dir", "file"]
    category: Category | None = None
    bytes: int = 0
    tokens: int = 0
    files: int = 0
    covered_by: list[IgnoreFile] = []
    token_method: TokenMethod | None = None
    truncated: bool = False
    collapsed: bool = False
    language: str | None = None
    skeleton: Accuracy = "unsupported"
    encoding_issue: bool = False


class CategoryStat(BaseModel):
    category: Category
    files: int
    bytes: int
    tokens: int
    percent: float


class Totals(BaseModel):
    files: int
    bytes: int
    active_tokens: int
    covered_tokens: int


class SkippedSample(BaseModel):
    path: str
    reason: str


class Skipped(BaseModel):
    permission: int = 0
    symlink: int = 0
    unreadable: int = 0
    cloud_placeholder: int = 0
    depth: int = 0
    file_limit: int = 0
    special: int = 0
    samples: list[SkippedSample] = []


class ScanRequest(RequestModel):
    pass


class ScanReport(BaseModel):
    scan_id: str
    root_name: str
    token_mode: TokenMode
    duration_ms: int
    nodes: list[Node]
    categories: list[CategoryStat]
    totals: Totals
    top: list[int]
    skipped: Skipped
    truncated: bool


# --- selection --------------------------------------------------------------

PathList = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=4096)]], Field(max_length=5_000)
]


class Selection(RequestModel):
    presets: Annotated[list[Preset], Field(max_length=16)] = []
    exclude: PathList = []
    include: PathList = []

    @model_validator(mode="after")
    def _no_overlap(self) -> "Selection":
        if set(self.exclude) & set(self.include):
            raise ValueError("Один путь указан и в exclude, и в include")
        return self


# --- skeleton ---------------------------------------------------------------


class FileSkeletonRequest(RequestModel):
    scan_id: str
    path: Annotated[str, Field(min_length=1, max_length=4096)]
    docstrings: bool = False


class FileSkeleton(BaseModel):
    path: str
    language: str | None
    accuracy: Accuracy
    status: Literal["ok", "partial", "failed"]
    reason: str | None = None
    text: str = ""
    source_tokens: int = 0
    skeleton_tokens: int = 0
    saved_percent: float = 0.0


class ProjectSkeletonRequest(RequestModel):
    scan_id: str
    selection: Selection
    docstrings: bool = False


class ProjectSkeleton(BaseModel):
    markdown: str
    filename: str
    files_included: int
    files_unsupported: int
    files_failed: int
    source_tokens: int
    skeleton_tokens: int
    saved_percent: float
    truncated: bool


# --- ignore files -----------------------------------------------------------


class IgnorePreviewRequest(RequestModel):
    scan_id: str
    target: Target
    selection: Selection


class DiffLine(BaseModel):
    kind: Literal["context", "add"]
    old_no: int | None
    new_no: int
    text: str


class PreviewWarning(BaseModel):
    code: str
    message: str
    paths: list[str] = []


class IgnorePreview(BaseModel):
    target: Target
    exists: bool
    base_sha256: str | None
    result_sha256: str
    eol: Literal["lf", "crlf"]
    diff: list[DiffLine]
    added_rules: list[str]
    already_present: list[str]
    result_text: str
    tokens_before: int
    tokens_after: int
    warnings: list[PreviewWarning]


Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class IgnoreWriteRequest(RequestModel):
    scan_id: str
    target: Target
    selection: Selection
    base_sha256: Sha256 | None
    result_sha256: Sha256
    confirm: Literal[True]


class IgnoreWriteResult(BaseModel):
    target: Target
    created: bool
    bytes_written: int
    sha256: str
    added_rules: int


def saved_percent(source: int, result: int) -> float:
    if source <= 0 or result >= source:
        return 0.0
    return round(100 * (source - result) / source, 1)
