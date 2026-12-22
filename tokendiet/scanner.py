"""Project walk: ignore rules, categories, token totals and the flat treemap tree."""

from __future__ import annotations

import os
import re
import secrets
import stat
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from pathspec import GitIgnoreSpec

from .models import (
    AppError, CategoryStat, Limits, Node, ScanReport, Selection, Skipped, SkippedSample,
    Totals, DATA_PRESET_MIN_TOKENS, PRESET_CATEGORY,
)
from .skeleton import ACCURACY, language_of, suffix_of
from .tokenizer import Tokenizer

IGNORE_FILES = (".gitignore", ".claudeignore", ".cursorignore")
MAX_COVERED_ENTRIES = 20_000
MAX_SAMPLES = 20
MAX_TOP = 100
MAX_IGNORE_BYTES = 1024 * 1024
BYTES_PER_TOKEN = 3.5  # fallback when content is not read
READERS = 8  # opening files dominates a scan, antivirus software included
READ_BATCH = 64  # bounds memory: at most this many files are held at once

_REPARSE_LINKS = {
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
}
_CLOUD = 0x00400000 | 0x00040000  # RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "bun.lockb", "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "cargo.lock", "go.sum",
    "composer.lock", "gemfile.lock", "mix.lock", "pubspec.lock", "podfile.lock",
    "packages.lock.json", "flake.lock", "gradle.lockfile", "deno.lock", ".terraform.lock.hcl",
}
BINARY_SUFFIXES = set(
    ".png .jpg .jpeg .gif .webp .bmp .ico .icns .tif .tiff .avif .heic .psd .mp3 .wav .ogg .flac "
    ".m4a .mp4 .mov .avi .mkv .webm .pdf .doc .docx .xls .xlsx .ppt .pptx .zip .gz .tgz .bz2 .xz "
    ".7z .rar .tar .zst .jar .war .whl .egg .exe .dll .so .dylib .a .o .obj .lib .pyc .pyd .class "
    ".wasm .woff .woff2 .ttf .otf .eot .db .sqlite .sqlite3 .bin .dat .pkl .npy .npz .onnx .pt "
    ".safetensors .parquet .dmg .iso .msi .apk".split()
)
CODE_SUFFIXES = set(
    ".py .pyi .pyw .js .mjs .cjs .jsx .ts .mts .cts .tsx .vue .svelte .astro .go .rs .java .kt .kts "
    ".scala .groovy .c .h .cc .cpp .cxx .hpp .hh .m .mm .cs .fs .vb .swift .rb .php .pl .pm .lua .r "
    ".jl .dart .ex .exs .erl .hrl .hs .clj .cljs .elm .ml .mli .zig .nim .sh .bash .zsh .fish .ps1 "
    ".psm1 .bat .cmd .html .htm .css .scss .sass .less .graphql .gql .proto .sol .ipynb .tf".split()
)
CONFIG_SUFFIXES = set(
    ".toml .yaml .yml .ini .cfg .conf .env .properties .editorconfig .plist .gradle .cmake .mk .hcl".split()
)
CONFIG_NAMES = {
    "package.json", "composer.json", "deno.json", "angular.json", "nx.json", "turbo.json",
    "lerna.json", "manifest.json", "vercel.json", "biome.json", "dockerfile", "makefile",
    "procfile", "gemfile", "pipfile", "justfile", "vagrantfile", "jenkinsfile", "cmakelists.txt",
    "requirements.txt", "go.mod", "codeowners",
}
DATA_SUFFIXES = set(".json .jsonl .ndjson .geojson .csv .tsv .xml .sql".split())
BUNDLE_DIRS = {"dist", "build", "out", ".next"}
LOG_DIRS = {"logs"}
TEST_DIRS = {"tests", "test", "__tests__", "fixtures", "__fixtures__", "__snapshots__", "testdata"}
_BUNDLE_NAME = re.compile(r"\.(min\.(js|css|mjs)|map|(bundle|chunk)\.(js|css|mjs))$")
_LOG_NAME = re.compile(r"\.log(\.\d+)?$")
_TEST_NAME = re.compile(r"^(test_.*\.py|conftest\.py)$|(_test|\.test|\.spec)\.[a-z0-9]+$")


def categorize(path: str, binary: bool, long_lines: bool = False) -> str:
    """First match wins; the order is part of the contract."""
    *folders, name = path.lower().split("/")
    dirs = set(folders)
    suffix = suffix_of(name)
    if name in LOCKFILES:
        return "lockfile"
    if binary:
        return "binary"
    minified = long_lines and suffix in {".js", ".mjs", ".cjs", ".css"}
    if _BUNDLE_NAME.search(name) or dirs & BUNDLE_DIRS or minified:
        return "bundle"
    if _LOG_NAME.search(name) or dirs & LOG_DIRS and suffix not in CODE_SUFFIXES:
        return "log"
    if dirs & TEST_DIRS or _TEST_NAME.search(name):
        return "test"
    if name in CONFIG_NAMES or re.match(r"(tsconfig|jsconfig)\b.*\.json$", name):
        return "config"
    if suffix in CONFIG_SUFFIXES or (name.startswith(".") and suffix not in CODE_SUFFIXES):
        return "config"
    if suffix in DATA_SUFFIXES:
        return "data"
    if suffix in CODE_SUFFIXES:
        return "code"
    return "docs"


def _decide(node: Node, presets: set[str], exclude: set[str], include: set[str]) -> bool:
    """Same decision as ``decideExcluded`` in the web panel."""
    if node.covered_by:
        return False
    path = node.path
    while path and (exclude or include):
        if path in exclude:
            return True
        if path in include:
            return False
        path = path.rpartition("/")[0]
    for preset in presets:
        if PRESET_CATEGORY[preset] == node.category:
            return preset != "data" or node.tokens >= DATA_PRESET_MIN_TOKENS
    return False


def excluded_files(nodes: list[Node], selection: Selection) -> list[Node]:
    presets, exclude, include = set(selection.presets), set(selection.exclude), set(selection.include)
    return [n for n in nodes if n.kind == "file" and _decide(n, presets, exclude, include)]


# --- ignore rules -----------------------------------------------------------


@dataclass(frozen=True)
class IgnoreLayer:
    base: str  # directory of the ignore file, "" for the root
    spec: GitIgnoreSpec


def parse_rules(text: str) -> GitIgnoreSpec:
    """Compile rules, dropping the ones pathspec rejects (git ignores them too)."""
    lines = text.lstrip("\ufeff").splitlines()
    try:
        return GitIgnoreSpec.from_lines(lines)
    except ValueError:
        good = []
        for line in lines:
            try:
                GitIgnoreSpec.from_lines([line])
            except ValueError:
                continue
            good.append(line)
        return GitIgnoreSpec.from_lines(good)


def match_layers(layers: tuple[IgnoreLayer, ...], path: str, is_dir: bool) -> bool | None:
    """Verdict of the closest layer with a matching rule, or None."""
    for layer in reversed(layers):
        relative = path[len(layer.base) + 1 :] if layer.base else path
        verdict = layer.spec.check_file(relative + ("/" if is_dir else "")).include
        if verdict is not None:
            return verdict
    return None


# --- filesystem helpers -----------------------------------------------------


def is_link(info: os.stat_result) -> bool:
    """Symlinks and Windows junctions. ``is_symlink`` alone misses junctions."""
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in _REPARSE_LINKS


def _is_cloud(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _CLOUD)


def safe_path(root: Path, relative: str) -> Path:
    """Resolve a client path inside ``root`` or raise ``bad_path``."""
    parts = relative.split("/")
    forbidden = "\0\\:" if os.name == "nt" else "\0"
    if (
        not relative
        or any(c in relative for c in forbidden)
        or any(part in ("", ".", "..") for part in parts)
    ):
        raise AppError(400, "bad_path", "Недопустимый путь")
    try:
        resolved = root.joinpath(*parts).resolve()
    except (OSError, RuntimeError, ValueError):
        raise AppError(400, "bad_path", "Недопустимый путь") from None
    if not resolved.is_relative_to(root):
        raise AppError(400, "bad_path", "Путь выходит за пределы проекта")
    return resolved


def read_head(path: Path | str, limit: int) -> bytes:
    """Read a regular file without following a link swapped in after the scan."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)  # a FIFO must not hang the reader
    if is_link(os.lstat(path)):
        raise OSError("link")
    handle = os.open(path, flags)
    with os.fdopen(handle, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("not a regular file")
        return stream.read(limit)


def decode(data: bytes, cut: bool = False) -> tuple[str | None, bool]:
    """Return (text, had_replacements); text is None for binary content."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data[: len(data) & ~1].decode("utf-16"), False
        except UnicodeDecodeError:
            return None, False
    if b"\0" in data[:8192]:
        return None, False
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError as exc:
        # A limit may cut the last character in half; that is not a bad encoding.
        if cut and exc.start >= len(data) - 3:
            return data[: exc.start].decode("utf-8"), False
        return data.decode("utf-8", errors="replace"), True


# --- walk -------------------------------------------------------------------


@dataclass
class _Dir:
    node: Node
    path: str  # absolute
    depth: int
    layers: dict[str, tuple[IgnoreLayer, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class _File:
    absolute: str
    name: str
    path: str  # relative, as on disk
    info: os.stat_result
    covered: list[str]


class Scanner:
    def __init__(self, root: Path, tokenizer: Tokenizer, limits: Limits | None = None) -> None:
        self.root = root.resolve()
        self.tokenizer = tokenizer
        self.limits = limits or Limits()

    def scan(self) -> ScanReport:
        started = time.perf_counter()
        self.nodes: list[Node] = []
        self.skipped = Skipped()
        self.truncated = False
        self.read_left = self.limits.max_total_read_bytes
        self.file_count = 0
        self.covered: list[tuple[Node, str]] = []

        root = self._add(None, self.root.name or str(self.root), "", "dir")
        # Breadth first: when a limit hits, the top of the tree is complete.
        queue = deque([_Dir(root, str(self.root), 0, {name: () for name in IGNORE_FILES})])
        with ThreadPoolExecutor(READERS, thread_name_prefix="reader") as self.pool:
            while queue:
                self._directory(queue.popleft(), queue)
        budget = MAX_COVERED_ENTRIES
        for node, path in self.covered:
            budget = self._measure_covered(node, path, budget)
        return self._report(started)

    def _add(self, parent: Node | None, name: str, path: str, kind: str, **extra: object) -> Node:
        node = Node.model_construct(
            id=len(self.nodes), parent=parent.id if parent else None, name=name, path=path, kind=kind,
            **{"covered_by": [], **extra},
        )
        self.nodes.append(node)
        return node

    def _skip(self, reason: str, path: str) -> None:
        setattr(self.skipped, reason, getattr(self.skipped, reason) + 1)
        if len(self.skipped.samples) < MAX_SAMPLES:
            self.skipped.samples.append(SkippedSample(path=clean(path), reason=reason))

    def _list(self, folder: str, relative: str) -> list[os.DirEntry[str]]:
        try:
            with os.scandir(folder) as entries:
                return sorted(entries, key=lambda e: e.name)
        except PermissionError:
            self._skip("permission", relative)
        except OSError:
            self._skip("unreadable", relative)
        return []

    def _directory(self, folder: _Dir, queue: deque[_Dir]) -> None:
        base = folder.node.path
        entries = self._list(folder.path, base or ".")
        layers = dict(folder.layers)
        files: list[_File] = []
        for entry in entries:
            if entry.name in IGNORE_FILES:
                spec = self._load_rules(entry)
                if spec is not None:
                    layers[entry.name] += (IgnoreLayer(base, spec),)
        for entry in entries:
            path = f"{base}/{entry.name}" if base else entry.name
            if entry.name == ".git":
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except PermissionError:
                self._skip("permission", path)
                continue
            except OSError:
                self._skip("unreadable", path)
                continue
            if is_link(info):
                self._skip("symlink", path)
                continue
            is_dir = stat.S_ISDIR(info.st_mode)
            if not is_dir and not stat.S_ISREG(info.st_mode):
                self._skip("special", path)
                continue
            covered = [n for n in IGNORE_FILES if match_layers(layers[n], path, is_dir)]
            if is_dir:
                if folder.depth + 1 > self.limits.max_depth:
                    self._skip("depth", path)
                    self.truncated = True
                    continue
                node = self._add(folder.node, clean(entry.name), clean(path), "dir", covered_by=covered)
                if covered:
                    node.collapsed = True
                    self.covered.append((node, entry.path))
                else:
                    queue.append(_Dir(node, entry.path, folder.depth + 1, layers))
                continue
            if self.file_count >= self.limits.max_files:
                self._skip("file_limit", path)
                self.truncated = True
                continue
            self.file_count += 1
            files.append(_File(entry.path, clean(entry.name), path, info, covered))
        for start in range(0, len(files), READ_BATCH):
            batch = files[start : start + READ_BATCH]
            for file, content in zip(batch, self.pool.map(self._read, [self._admit(f) for f in batch])):
                self._file(folder.node, file, content)

    def _admit(self, file: _File) -> str | None:
        """Path to read, or None when the file is counted without its content."""
        if file.covered or suffix_of(file.path) in BINARY_SUFFIXES or _is_cloud(file.info):
            return None
        if self.read_left <= 0:
            return None
        self.read_left -= min(file.info.st_size, self.limits.max_file_bytes)
        return file.absolute

    def _read(self, path: str | None) -> bytes | OSError | None:
        if path is None:
            return None
        try:
            return read_head(path, self.limits.max_file_bytes)
        except OSError as exc:
            return exc

    def _load_rules(self, entry: os.DirEntry[str]) -> GitIgnoreSpec | None:
        try:
            text, _ = decode(read_head(entry.path, MAX_IGNORE_BYTES), cut=True)
        except OSError:
            return None
        return parse_rules(text) if text else None

    def _file(self, parent: Node, file: _File, content: bytes | OSError | None) -> None:
        path, size = file.path, file.info.st_size
        binary = suffix_of(path) in BINARY_SUFFIXES
        language = language_of(path)
        node = self._add(
            parent, file.name, clean(path), "file", bytes=size, files=1, covered_by=file.covered,
            language=language, skeleton=ACCURACY.get(language or "", "unsupported"),
        )
        long_lines = False
        if binary:
            node.token_method = "none"
        elif isinstance(content, bytes):
            cut = len(content) < size
            text, node.encoding_issue = decode(content, cut)
            if text is None:
                binary = True
                node.token_method = "none"
                node.encoding_issue = False
            else:
                tokens = self.tokenizer.count(text)
                if cut and content:
                    node.truncated = True
                    tokens = round(tokens * size / len(content))
                node.tokens = tokens
                node.token_method = self.tokenizer.mode
                long_lines = len(text) > 500 * (text.count("\n") + 1)
        else:
            self._by_size(node)
            if isinstance(content, PermissionError):
                self._skip("permission", path)
            elif isinstance(content, OSError):
                self._skip("unreadable", path)
            elif _is_cloud(file.info):
                self._skip("cloud_placeholder", path)
            elif not file.covered:
                self.truncated = True  # the total read limit is exhausted
        node.category = categorize(path, binary, long_lines)
        if node.category == "binary":
            node.language, node.skeleton = None, "unsupported"
        elif binary:  # a lock file such as bun.lockb
            node.tokens, node.token_method = 0, "none"

    @staticmethod
    def _by_size(node: Node) -> None:
        node.tokens = round(node.bytes / BYTES_PER_TOKEN)
        node.token_method = "size_estimate"

    def _measure_covered(self, node: Node, path: str, budget: int) -> int:
        """Sizes only: contents of ignored directories are never read."""
        stack = [path]
        while stack and budget > 0:
            try:
                with os.scandir(stack.pop()) as entries:
                    for entry in entries:
                        budget -= 1
                        if budget <= 0:
                            break
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if is_link(info):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(entry.path)
                        elif stat.S_ISREG(info.st_mode):
                            node.files += 1
                            node.bytes += info.st_size
                            if suffix_of(entry.name) not in BINARY_SUFFIXES:
                                node.tokens += round(info.st_size / BYTES_PER_TOKEN)
            except OSError:
                continue
        if budget <= 0:
            node.truncated = True
        return budget

    def _report(self, started: float) -> ScanReport:
        nodes = self.nodes
        active: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
        covered_tokens = 0
        for node in nodes:
            if node.covered_by:
                covered_tokens += node.tokens
            elif node.kind == "file":
                stats = active[node.category or "docs"]
                stats[0] += 1
                stats[1] += node.bytes
                stats[2] += node.tokens
        for node in reversed(nodes):  # children always follow their parent
            if node.parent is not None:
                parent = nodes[node.parent]
                parent.bytes += node.bytes
                parent.tokens += node.tokens
                parent.files += node.files
        total = sum(s[2] for s in active.values())
        categories = [
            CategoryStat(
                category=name, files=s[0], bytes=s[1], tokens=s[2],
                percent=round(100 * s[2] / total, 1) if total else 0.0,
            )
            for name, s in sorted(active.items(), key=lambda kv: -kv[1][2])
        ]
        heavy = [n for n in nodes if n.kind == "file" and not n.covered_by]
        heavy.sort(key=lambda n: (-n.tokens, -n.bytes, n.path))
        return ScanReport.model_construct(
            scan_id=secrets.token_hex(8), root_name=nodes[0].name, token_mode=self.tokenizer.mode,
            duration_ms=round(1000 * (time.perf_counter() - started)), nodes=nodes,
            categories=categories,
            totals=Totals(
                files=nodes[0].files, bytes=nodes[0].bytes, active_tokens=total,
                covered_tokens=covered_tokens,
            ),
            top=[n.id for n in heavy[:MAX_TOP]], skipped=self.skipped, truncated=self.truncated,
        )


def clean(name: str) -> str:
    """Undecodable POSIX names carry surrogates that JSON cannot encode."""
    return name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
