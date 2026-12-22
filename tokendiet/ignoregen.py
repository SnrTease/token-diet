"""Generate ignore rules, preview them as a diff and append them safely."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .models import (
    AppError, DiffLine, IgnorePreview, IgnoreWriteRequest, IgnoreWriteResult, Node,
    PreviewWarning, ScanReport, Selection,
)
from .scanner import (
    BUNDLE_DIRS, LOG_DIRS, LOCKFILES, TEST_DIRS, excluded_files, is_link, parse_rules, suffix_of,
)

TARGETS = (".claudeignore", ".cursorignore")
HEADER = "# tokendiet"
MAX_IGNORE_BYTES = 1024 * 1024
MAX_WARNING_PATHS = 20


def escape_rule(path: str) -> str:
    """Escape a literal path for gitignore syntax."""
    path = re.sub(r"([\\*?\[\]])", r"\\\1", path)
    return re.sub(r" +$", lambda m: "\\ " * len(m[0]), path)


# --- current file -----------------------------------------------------------


@dataclass
class _Existing:
    path: Path
    data: bytes | None  # None when the file does not exist

    @property
    def sha256(self) -> str | None:
        return None if self.data is None else hashlib.sha256(self.data).hexdigest()


def _read_existing(root: Path, target: str) -> _Existing:
    if target not in TARGETS:
        raise AppError(400, "bad_path", "Недопустимое имя файла")
    path = root / target
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return _Existing(path, None)
    except PermissionError:
        raise AppError(403, "permission_denied", f"Нет доступа к {target}") from None
    if is_link(info) or not stat.S_ISREG(info.st_mode):
        raise AppError(409, "unsafe_target", f"{target} является ссылкой или не обычным файлом")
    if info.st_size > MAX_IGNORE_BYTES:
        raise AppError(409, "unsafe_target", f"{target} больше 1 МБ, это не похоже на список правил")
    try:
        return _Existing(path, path.read_bytes())
    except PermissionError:
        raise AppError(403, "permission_denied", f"Не удалось прочитать {target}") from None


# --- rules ------------------------------------------------------------------


class _Tree:
    """Uncovered files of a scan with fast prefix and rule checks."""

    def __init__(self, report: ScanReport) -> None:
        self.files = [n for n in report.nodes if n.kind == "file" and not n.covered_by]
        self.children: dict[str, list[Node]] = defaultdict(list)
        for node in report.nodes[1:]:
            self.children[report.nodes[node.parent].path].append(node)  # type: ignore[index]

    def matched(self, text: str) -> set[str]:
        """Paths ignored by ``text``, with git's rule about excluded parents."""
        spec = parse_rules(text)
        hits: set[str] = set()
        stack = [("", False)]
        while stack:
            folder, inside = stack.pop()
            for node in self.children.get(folder, ()):
                if node.covered_by:
                    continue
                is_dir = node.kind == "dir"
                ignored = inside or bool(spec.check_file(node.path + ("/" if is_dir else "")).include)
                if is_dir:
                    stack.append((node.path, ignored))
                elif ignored:
                    hits.add(node.path)
        return hits

    def under(self, folder: str) -> set[str]:
        """Uncovered files below ``folder``."""
        hits: set[str] = set()
        stack = [folder]
        while stack:
            for node in self.children.get(stack.pop(), ()):
                if node.kind == "dir":
                    stack.append(node.path)
                elif not node.covered_by:
                    hits.add(node.path)
        return hits

    def named(self, head: str, tail: str) -> set[str]:
        """What ``head*tail`` ignores at any depth; folders can match as well."""
        hits: set[str] = set()
        for nodes in self.children.values():
            for node in nodes:
                name = node.name
                if len(name) < len(head) + len(tail) or not (
                    name.startswith(head) and name.endswith(tail)
                ):
                    continue
                if node.kind == "dir":
                    hits |= self.under(node.path)
                elif not node.covered_by:
                    hits.add(node.path)
        return hits


@dataclass(frozen=True)
class _Pattern:
    """A rule plus a cheap way to learn what it hits in a scanned tree."""

    rule: str
    folder: str | None = None
    head: str = ""
    tail: str = ""

    def hits(self, tree: _Tree) -> set[str]:
        return tree.named(self.head, self.tail) if self.folder is None else tree.under(self.folder)

    @staticmethod
    def glob(head: str, tail: str) -> "_Pattern":
        return _Pattern(f"{escape_rule(head)}*{escape_rule(tail)}", head=head, tail=tail)


def _patterns(node: Node) -> list[_Pattern]:
    """Short patterns that may describe a file, the most readable first."""
    *folders, name = node.path.split("/")
    lower = [f.lower() for f in folders]
    named = {"bundle": BUNDLE_DIRS, "log": LOG_DIRS, "test": TEST_DIRS}.get(node.category or "", set())
    result = []
    for index, folder in enumerate(lower):
        if folder in named:
            path = "/".join(folders[: index + 1])
            result.append(_Pattern(f"/{escape_rule(path)}/", folder=path))
            break
    suffix = suffix_of(name)
    if node.category == "lockfile" and name.lower() in LOCKFILES:
        result.append(_Pattern(escape_rule(name), head=name))
    elif node.category == "log" and suffix == ".log":
        result.append(_Pattern.glob("", name[-4:]))
    elif node.category == "bundle":
        found = re.search(r"\.(min\.\w+|map|bundle\.\w+|chunk\.\w+)$", name, re.I)
        if found:
            result.append(_Pattern.glob("", found[0]))
    elif node.category == "test":
        found = re.search(r"(_test|\.test|\.spec)\.\w+$", name)
        if found:
            result.append(_Pattern.glob("", found[0]))
        elif name.startswith("test_") and suffix == ".py":
            result.append(_Pattern.glob("test_", ".py"))
    elif node.category == "binary" and suffix:
        result.append(_Pattern.glob("", name[len(name) - len(suffix) :]))
    return result


def build_rules(
    tree: _Tree, wanted: list[Node], selection: Selection, kept_by_user: set[str]
) -> tuple[list[str], list[str]]:
    """Return (rules, paths that gitignore syntax cannot express).

    A short pattern may also hit ``kept_by_user``: the caller restores those.
    """
    names = {n.path for n in wanted}
    lost = sorted(p for p in names if "\n" in p or "\r" in p or "\ufffd" in p)
    names -= set(lost)
    left = set(names)
    rules: list[str] = []

    # Folders excluded by hand stay folders, so files added later are covered too.
    for folder in sorted(p for p in selection.exclude if p in tree.children):
        everything = tree.under(folder)
        inside = everything & left
        if not inside:
            continue
        keep = everything - names
        _folder_rules(tree, folder, keep, rules)
        left -= inside

    tried: dict[str, set[str]] = {}
    order = {"lockfile": 0, "bundle": 1, "log": 2, "test": 3, "data": 4, "binary": 5}
    for node in sorted(wanted, key=lambda n: (order.get(n.category or "", 9), n.path)):
        if node.path not in left:
            continue
        for pattern in _patterns(node):
            rule = pattern.rule
            if rule not in tried:
                tried[rule] = pattern.hits(tree)
            if node.path in tried[rule] and tried[rule] <= names | kept_by_user:
                rules.append(rule)
                left -= tried[rule]
                break
        else:
            rules.append("/" + escape_rule(node.path))
            left.discard(node.path)
    return rules, lost


def _folder_rules(tree: _Tree, folder: str, keep: set[str], rules: list[str]) -> None:
    """``/dir/`` or, with kept files inside, a chain that git can re-include from."""
    base = "/" + escape_rule(folder)
    if not any(k.startswith(folder + "/") for k in keep):
        rules.append(base + "/")
        return
    rules.append(base + "/*")
    for node in sorted(tree.children[folder], key=lambda n: n.path):
        if node.kind == "file" and node.path in keep:
            rules.append("!/" + escape_rule(node.path))
        elif node.kind == "dir" and any(k.startswith(node.path + "/") for k in keep):
            rules.append("!/" + escape_rule(node.path) + "/")
            _folder_rules(tree, node.path, keep, rules)


# --- merge ------------------------------------------------------------------


@dataclass
class Plan:
    existing: _Existing
    result: bytes
    preview: IgnorePreview


def _split(text: str) -> list[str]:
    return re.split(r"\r\n|\n|\r", text)


def plan(root: Path, report: ScanReport, target: str, selection: Selection) -> Plan:
    """Compute the exact bytes a write would produce, without touching the disk."""
    existing = _read_existing(root, target)
    old = existing.data or b""
    try:
        text = old.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AppError(
            422, "unsupported_encoding", f"{target} не в UTF-8: дописывать небезопасно"
        ) from None
    crlf = text.count("\r\n")
    use_crlf = crlf * 2 > text.count("\n") if "\n" in text else False
    newline = "\r\n" if use_crlf else "\n"

    tree = _Tree(report)
    wanted = excluded_files(report.nodes, selection)
    kept_by_user = _kept_by_user(text, wanted, selection)
    wanted = [n for n in wanted if n.path not in kept_by_user]
    rules, lost = build_rules(tree, wanted, selection, kept_by_user)
    names = {n.path for n in wanted}
    warnings: list[PreviewWarning] = []
    if kept_by_user:
        warnings.append(_warn(
            "kept_by_user_rule", f"Оставлены: их возвращает правило «!» в {target}", sorted(kept_by_user)
        ))
    if lost:
        warnings.append(_warn("unrepresentable_path", "Эти имена нельзя записать правилом", lost))

    # Order matters once negations are involved, so such a set is kept whole.
    present = {line.rstrip() for line in _split(text)}
    chained = any(r.startswith("!") for r in rules)
    already = [] if chained and not set(rules) <= present else [r for r in rules if r in present]
    added = [r for r in rules if r not in already]

    if added:
        # The user's own "!rule" must keep working below the new patterns.
        extra = tree.matched(_join(text, added)) - names - tree.matched(text)
        own = [line.rstrip() for line in _split(text) if line.startswith("!")]
        if extra and own:
            added += [rule for rule in dict.fromkeys(own) if rule not in added]
            # Files excluded by hand win over an older "!rule".
            reopened = names - set(lost) - tree.matched(_join(text, added))
            added += ["/" + escape_rule(path) for path in sorted(reopened)]

    result = old
    if added:
        lead = "" if not text or text.endswith(("\n", "\r")) else newline
        gap = newline if text.strip() else ""
        header = [] if HEADER in present else [HEADER]
        block = lead + gap + newline.join([*header, *added]) + newline
        result = old + block.encode("utf-8")
    result_text = result.decode("utf-8-sig")

    ignored = tree.matched(result_text)
    missed, extra = sorted(names - ignored - set(lost)), sorted(ignored - names - tree.matched(text))
    if missed:
        warnings.append(_warn("not_covered", "Правила не закрывают эти файлы", missed))
    if extra:
        warnings.append(_warn("extra_covered", "Правила заденут и эти файлы", extra))
    before = sum(n.tokens for n in tree.files)
    after = sum(n.tokens for n in tree.files if n.path not in ignored)

    old_lines, new_lines = _lines(text), _lines(result_text)
    diff = [
        DiffLine(
            kind="context" if i < len(old_lines) else "add",
            old_no=i + 1 if i < len(old_lines) else None, new_no=i + 1, text=line,
        )
        for i, line in enumerate(new_lines)
    ]
    return Plan(existing, result, IgnorePreview(
        target=target, exists=existing.data is not None, base_sha256=existing.sha256,
        result_sha256=hashlib.sha256(result).hexdigest(), eol="crlf" if use_crlf else "lf",
        diff=diff, added_rules=added, already_present=already, result_text=result_text,
        tokens_before=before, tokens_after=after, warnings=warnings,
    ))


def _kept_by_user(text: str, wanted: list[Node], selection: Selection) -> set[str]:
    """Files that an existing negation re-includes, unless excluded by hand."""
    if not any(line.startswith("!") for line in _split(text)):
        return set()
    spec = parse_rules(text)
    by_hand = {n.path for n in excluded_files(wanted, selection.model_copy(update={"presets": []}))}
    return {
        n.path for n in wanted if n.path not in by_hand and spec.check_file(n.path).include is False
    }


def _join(text: str, rules: list[str]) -> str:
    return text + "\n" + "\n".join(rules)


def _lines(text: str) -> list[str]:
    lines = _split(text)
    return lines[:-1] if lines[-1] == "" else lines


def _warn(code: str, message: str, paths: list[str]) -> PreviewWarning:
    return PreviewWarning(
        code=code, message=f"{message} ({len(paths)})", paths=paths[:MAX_WARNING_PATHS]
    )


# --- write ------------------------------------------------------------------


def write(root: Path, report: ScanReport, request: IgnoreWriteRequest) -> IgnoreWriteResult:
    """Append rules if the file is still the one the user previewed."""
    planned = plan(root, report, request.target, request.selection)
    if planned.existing.sha256 != request.base_sha256:
        raise _conflict(request.target)
    preview = planned.preview
    if preview.result_sha256 != request.result_sha256:
        raise AppError(409, "preview_stale", "Правила отличаются от показанных: обновите превью")
    created = planned.existing.data is None
    if preview.added_rules:
        try:
            _replace(planned.existing, planned.result, root, request.target)
        except PermissionError:
            raise AppError(
                403, "permission_denied",
                f"Не удалось записать {request.target}: нет прав или файл открыт другой программой",
            ) from None
        except OSError as exc:
            raise AppError(
                500, "internal", f"Не удалось записать {request.target}: {exc.strerror or 'ошибка диска'}"
            ) from None
    return IgnoreWriteResult(
        target=request.target, created=created and bool(preview.added_rules),
        bytes_written=len(planned.result) if preview.added_rules else 0,
        sha256=preview.result_sha256, added_rules=len(preview.added_rules),
    )


def _conflict(target: str) -> AppError:
    return AppError(409, "ignore_conflict", f"{target} изменился на диске после превью")


def _replace(existing: _Existing, data: bytes, root: Path, target: str) -> None:
    temporary = root / f"{target}.{secrets.token_hex(6)}.tmp"
    try:
        with open(temporary, "xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if existing.data is not None:
            os.chmod(temporary, stat.S_IMODE(os.lstat(existing.path).st_mode))
        if _read_existing(root, target).sha256 != existing.sha256:
            raise _conflict(target)
        if existing.data is None:
            _publish_new(temporary, existing.path, data, target)
        else:
            os.replace(temporary, existing.path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        except OSError:
            pass  # the original is intact; a stray temporary is harmless


def _publish_new(temporary: Path, path: Path, data: bytes, target: str) -> None:
    """Create the file without overwriting one that appeared a moment ago."""
    try:
        os.link(temporary, path)  # atomic and fails if the name exists
        return
    except FileExistsError:
        raise _conflict(target) from None
    except (OSError, NotImplementedError):
        pass  # no hard links here (FAT, some network drives)
    try:
        stream = open(path, "xb")
    except FileExistsError:
        raise _conflict(target) from None
    try:
        with stream:
            stream.write(data)
    except OSError:
        os.unlink(path)
        raise
