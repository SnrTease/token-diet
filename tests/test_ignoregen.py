import os
import shutil
import subprocess

import pytest

from conftest import by_path, scan, symlink, write_files
from tokendiet import ignoregen
from tokendiet.ignoregen import escape_rule, plan, write
from tokendiet.models import AppError, IgnoreWriteRequest, Selection
from tokendiet.scanner import excluded_files

TARGET = ".claudeignore"
PROJECT = {
    "package-lock.json": "{}\n" * 50, "web/package-lock.json": "{}\n", "dist/app.bundle.js": "x\n" * 50,
    "logs/dev.log": "line\n" * 50, "server.log": "line\n", "src/a.py": "x = 1\n", "src/b.py": "x = 1\n",
    "tests/test_a.py": "x\n", "tests/data/big.json": "{}\n", "img/logo.png": b"\0", "README.md": "hi\n",
    "src/test_inline.py": "x\n", "src/Cart.test.tsx": "x\n",
}
ALL = ["lockfiles", "bundles", "logs", "data", "tests", "binaries"]


def make(root, selection, target=TARGET):
    root = root.resolve()
    return plan(root, scan(root), target, selection)


def commit(root, selection, **changes):
    root = root.resolve()
    report = scan(root)
    preview = plan(root, report, TARGET, selection).preview
    fields = dict(
        scan_id=report.scan_id, target=TARGET, selection=selection, base_sha256=preview.base_sha256,
        result_sha256=preview.result_sha256, confirm=True) | changes
    return write(root, report, IgnoreWriteRequest(**fields))


def test_presets_give_short_rules(tmp_path):
    write_files(tmp_path, PROJECT)
    preview = make(tmp_path, Selection(presets=ALL)).preview
    assert preview.added_rules == [
        "package-lock.json", "/dist/", "/logs/", "*.log", "*.test.tsx", "test_*.py", "/tests/", "*.png"]
    assert preview.warnings == [] and preview.tokens_after < preview.tokens_before


def test_pattern_that_hits_other_files_is_not_used(tmp_path):
    write_files(tmp_path, {"dist/a.js": "x", "dist/keep.js": "x", "dist/b.js": "x"})
    preview = make(tmp_path, Selection(presets=["bundles"], include=["dist/keep.js"])).preview
    assert preview.added_rules == ["/dist/a.js", "/dist/b.js"] and preview.warnings == []


def test_folder_with_kept_file_uses_a_chain(tmp_path):
    write_files(tmp_path, {"a/x.py": "x", "a/b/keep.py": "x", "a/b/y.py": "x", "a/c/z.py": "x"})
    preview = make(tmp_path, Selection(exclude=["a"], include=["a/b/keep.py"])).preview
    assert preview.added_rules == ["/a/*", "!/a/b/", "/a/b/*", "!/a/b/keep.py"]
    assert preview.warnings == []


SELECTIONS = [
    Selection(presets=ALL),
    Selection(presets=["logs"], include=["logs/dev.log"]),
    Selection(exclude=["tests"], include=["tests/data"]),
    Selection(exclude=["src/a.py", "web"], presets=["binaries"]),
    Selection(exclude=["odd"], include=["odd/#hash.txt"]),
    Selection(exclude=["odd/[1].txt", "odd/!bang.txt", "odd/#hash.txt", "odd/a b.txt"]),
]


@pytest.mark.skipif(not shutil.which("git"), reason="git не установлен")
@pytest.mark.parametrize("selection", SELECTIONS, ids=range(len(SELECTIONS)))
def test_real_git_agrees(tmp_path, selection):
    odd = {f"odd/{n}": "x" for n in ("[1].txt", "1.txt", "!bang.txt", "#hash.txt", "a b.txt")}
    write_files(tmp_path, PROJECT | odd)
    report = scan(tmp_path)
    rules = make(tmp_path, selection).preview.result_text
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text(rules, encoding="utf-8", newline="\n")
    files = [n.path for n in report.nodes if n.kind == "file"]
    result = subprocess.run(
        ["git", "-C", str(tmp_path), "check-ignore", "-z", "--stdin"],
        input="\0".join(files).encode(), capture_output=True)
    ignored = {p for p in result.stdout.decode().split("\0") if p}
    assert ignored == {n.path for n in excluded_files(report.nodes, selection)}


def test_escape():
    assert escape_rule("a[1]*?.txt") == r"a\[1\]\*\?.txt" and escape_rule("a  ") == r"a\ \ "


@pytest.mark.parametrize("old, newline", [
    (b"mine\n", b"\n"), (b"mine\r\nother\r\n", b"\r\n"), (b"no-newline", b"\n"),
    (b"a\r\nb\r\nc\n", b"\r\n"), (b"\xef\xbb\xbfmine\r\n", b"\r\n"), (b"", b"\n"),
    (b"# only a comment\r\nlast", b"\r\n"),
])
def test_append_only(tmp_path, old, newline):
    write_files(tmp_path, PROJECT | {TARGET: old})
    result = make(tmp_path, Selection(presets=["lockfiles"])).result
    assert result.startswith(old) and result.endswith(b"# tokendiet" + newline + b"package-lock.json" + newline)
    commit(tmp_path, Selection(presets=["lockfiles"]))
    assert (tmp_path / TARGET).read_bytes() == result


def test_diff_marks_only_additions(tmp_path):
    write_files(tmp_path, PROJECT | {TARGET: "mine\n"})
    diff = make(tmp_path, Selection(presets=["lockfiles"])).preview.diff
    assert [(d.kind, d.old_no, d.new_no, d.text) for d in diff] == [
        ("context", 1, 1, "mine"), ("add", None, 2, ""), ("add", None, 3, "# tokendiet"),
        ("add", None, 4, "package-lock.json")]


def test_second_write_adds_nothing(tmp_path):
    write_files(tmp_path, PROJECT)
    selection = Selection(presets=ALL)
    assert commit(tmp_path, selection).created
    before = (tmp_path / TARGET).read_bytes()
    again = commit(tmp_path, selection)
    assert (again.added_rules, again.bytes_written) == (0, 0)
    assert (tmp_path / TARGET).read_bytes() == before


def test_existing_negation_survives(tmp_path):
    write_files(tmp_path, {"a.log": "x\n" * 9, "keep.log": "x\n" * 9, TARGET: "!keep.log\n"})
    preview = make(tmp_path, Selection(presets=["logs"])).preview
    assert preview.added_rules == ["*.log", "!keep.log"]
    assert [w.code for w in preview.warnings] == ["kept_by_user_rule"]
    commit(tmp_path, Selection(presets=["logs"]))
    nodes = by_path(scan(tmp_path))
    assert nodes["a.log"].covered_by and not nodes["keep.log"].covered_by


def test_manual_exclusion_beats_old_negation(tmp_path):
    write_files(tmp_path, {"a.log": "x", "keep.log": "x", "other.log": "x", TARGET: "!keep.log\n!other.log\n"})
    selection = Selection(presets=["logs"], exclude=["keep.log"])
    commit(tmp_path, selection)
    nodes = by_path(scan(tmp_path))
    assert [bool(nodes[p].covered_by) for p in ("a.log", "keep.log", "other.log")] == [True, True, False]


def test_conflicts(tmp_path):
    write_files(tmp_path, PROJECT | {TARGET: "mine\n"})
    selection = Selection(presets=["logs"])
    for changes, code in (
        ({"base_sha256": None}, "ignore_conflict"), ({"base_sha256": "0" * 64}, "ignore_conflict"),
        ({"result_sha256": "0" * 64}, "preview_stale"),
    ):
        with pytest.raises(AppError) as error:
            commit(tmp_path, selection, **changes)
        assert (error.value.status, error.value.code) == (409, code)
    assert (tmp_path / TARGET).read_bytes() == b"mine\n"


def test_change_right_before_replace(tmp_path, monkeypatch):
    write_files(tmp_path, PROJECT | {TARGET: "mine\n"})
    real = os.fsync

    def edit_meanwhile(handle):
        (tmp_path / TARGET).write_bytes(b"edited\n")
        real(handle)

    monkeypatch.setattr(ignoregen.os, "fsync", edit_meanwhile)
    with pytest.raises(AppError) as error:
        commit(tmp_path, Selection(presets=["logs"]))
    assert error.value.code == "ignore_conflict"
    assert (tmp_path / TARGET).read_bytes() == b"edited\n"
    assert not list(tmp_path.glob("*.tmp"))


def test_file_appears_while_creating(tmp_path, monkeypatch):
    write_files(tmp_path, PROJECT)
    real = ignoregen._publish_new

    def race(temporary, path, data, target):
        path.write_bytes(b"foreign\n")
        real(temporary, path, data, target)

    monkeypatch.setattr(ignoregen, "_publish_new", race)
    with pytest.raises(AppError):
        commit(tmp_path, Selection(presets=["logs"]))
    assert (tmp_path / TARGET).read_bytes() == b"foreign\n" and not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("failure, status", [(PermissionError(), 403), (OSError(28, "No space left"), 500)])
def test_failed_replace_keeps_original(tmp_path, monkeypatch, failure, status):
    write_files(tmp_path, PROJECT | {TARGET: "mine\n"})

    def fail(*_):
        raise failure

    monkeypatch.setattr(ignoregen.os, "replace", fail)
    with pytest.raises(AppError) as error:
        commit(tmp_path, Selection(presets=["logs"]))
    assert error.value.status == status
    assert (tmp_path / TARGET).read_bytes() == b"mine\n" and not list(tmp_path.glob("*.tmp"))


def test_without_hard_links(tmp_path, monkeypatch):
    write_files(tmp_path, PROJECT)

    def unsupported(*_):
        raise OSError

    monkeypatch.setattr(ignoregen.os, "link", unsupported)
    assert commit(tmp_path, Selection(presets=["logs"])).created
    assert b"/logs/" in (tmp_path / TARGET).read_bytes()


def test_unsafe_targets(tmp_path):
    root = write_files(tmp_path / "root", PROJECT)
    (root / TARGET).mkdir()
    with pytest.raises(AppError) as error:
        make(root, Selection())
    assert error.value.code == "unsafe_target"
    for name in (".gitignore", "../.claudeignore", "a.txt"):
        with pytest.raises(AppError):
            make(root, Selection(), name)


def test_link_target_is_refused(tmp_path):
    root = write_files(tmp_path / "root", PROJECT)
    outside = tmp_path / "outside.txt"
    outside.write_text("mine")
    symlink(root / TARGET, outside)
    with pytest.raises(AppError) as error:
        make(root, Selection(presets=["logs"]))
    assert error.value.code == "unsafe_target" and outside.read_text() == "mine"


def test_foreign_encoding_is_refused(tmp_path):
    write_files(tmp_path, PROJECT | {TARGET: "правило\n".encode("cp1251")})
    with pytest.raises(AppError) as error:
        make(tmp_path, Selection())
    assert (error.value.status, error.value.code) == (422, "unsupported_encoding")
