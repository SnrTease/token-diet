import os
import sys

import pytest

from conftest import by_path, junction, scan, symlink, write_files
from tokendiet import scanner
from tokendiet.models import AppError
from tokendiet.scanner import categorize, decode, safe_path


@pytest.mark.parametrize("path, expected", [
    ("package-lock.json", "lockfile"),
    ("fixtures/yarn.lock", "lockfile"),
    ("dist/app.bundle.js", "bundle"),
    ("src/vendor/jquery.min.js", "bundle"),
    ("logs/dev.log", "log"),
    ("server.log.2", "log"),
    ("logs/rotate.py", "code"),
    ("fixtures/catalog.json", "test"),
    ("tests/test_orders.py", "test"),
    ("src/Cart.test.tsx", "test"),
    ("src/contest.py", "code"),
    ("package.json", "config"),
    ("tsconfig.build.json", "config"),
    (".env", "config"),
    ("data/export.csv", "data"),
    ("src/api/orders.py", "code"),
    ("README.md", "docs"),
    ("LICENSE", "docs"),
])
def test_categories(path, expected):
    assert categorize(path, binary=False) == expected


def test_binary_beats_folder_but_not_lockfile():
    assert categorize("tests/logo.png", binary=True) == "binary"
    assert categorize("bun.lockb", binary=True) == "lockfile"


def test_minified_by_content(tmp_path):
    write_files(tmp_path, {"lib.js": "var a=1;" * 200, "ok.js": "var a = 1;\n" * 200})
    nodes = by_path(scan(tmp_path))
    assert nodes["lib.js"].category == "bundle" and nodes["ok.js"].category == "code"


def test_tree_invariants(tmp_path):
    write_files(tmp_path, {
        "a/b/c.py": "x = 1\n" * 50, "a/d.md": "text " * 50, "e.json": '{"a": 1}', "logo.png": b"\x89PNG\0",
        "node_modules/x/i.js": "x" * 700, ".gitignore": "node_modules/\n",
    })
    report = scan(tmp_path)
    nodes = report.nodes
    assert [n.id for n in nodes] == list(range(len(nodes)))
    assert all(n.parent < n.id for n in nodes[1:]) and nodes[0].parent is None
    for node in nodes:
        if node.kind == "dir" and not node.collapsed:
            kids = [n for n in nodes if n.parent == node.id]
            assert (node.tokens, node.bytes, node.files) == (
                sum(k.tokens for k in kids), sum(k.bytes for k in kids), sum(k.files for k in kids))
    assert sum(c.tokens for c in report.categories) == report.totals.active_tokens
    assert report.totals.active_tokens + report.totals.covered_tokens == nodes[0].tokens
    ignored = by_path(report)["node_modules"]
    assert ignored.collapsed and ignored.tokens == 200 and "node_modules/x" not in by_path(report)
    logo = by_path(report)["logo.png"]
    assert (logo.category, logo.tokens, logo.token_method) == ("binary", 0, "none")


def test_git_folder_is_skipped(tmp_path):
    write_files(tmp_path, {".git/config": "x", "a.py": "x"})
    assert set(by_path(scan(tmp_path))) == {"", "a.py"}


def test_nested_ignore_files(tmp_path):
    write_files(tmp_path, {
        ".gitignore": "*.tmp\n/only-root.txt\n", "a.tmp": "x", "only-root.txt": "x",
        "sub/.gitignore": "!keep.tmp\n/local.txt\n", "sub/keep.tmp": "x", "sub/b.tmp": "x",
        "sub/local.txt": "x", "local.txt": "x", "sub/only-root.txt": "x",
        ".cursorignore": "docs/\n", ".claudeignore": "secret.md\n", "docs/a.md": "x", "secret.md": "x",
    })
    covered = {p: n.covered_by for p, n in by_path(scan(tmp_path)).items() if n.covered_by}
    assert covered == {
        "a.tmp": [".gitignore"], "only-root.txt": [".gitignore"], "sub/b.tmp": [".gitignore"],
        "sub/local.txt": [".gitignore"], "docs": [".cursorignore"], "secret.md": [".claudeignore"],
    }


def test_excluded_parent_beats_negation(tmp_path):
    write_files(tmp_path, {".gitignore": "logs/\n!logs/keep.log\n", "logs/keep.log": "x"})
    nodes = by_path(scan(tmp_path))
    assert nodes["logs"].collapsed and "logs/keep.log" not in nodes


def test_broken_rule_does_not_disable_the_rest(tmp_path):
    write_files(tmp_path, {".gitignore": "!\n*.tmp\n", "a.tmp": "x"})
    assert by_path(scan(tmp_path))["a.tmp"].covered_by == [".gitignore"]


def test_symlinks_are_not_followed(tmp_path):
    outside = write_files(tmp_path / "outside", {"secret.txt": "s"})
    root = write_files(tmp_path / "root", {"a.py": "x"})
    symlink(root / "loop", root, is_dir=True)
    symlink(root / "out", outside, is_dir=True)
    symlink(root / "broken", root / "missing")
    report = scan(root)
    assert set(by_path(report)) == {"", "a.py"} and report.skipped.symlink == 3


def test_junctions_are_not_followed(tmp_path):
    outside = write_files(tmp_path / "outside", {"secret.txt": "s"})
    root = write_files(tmp_path / "root", {"a.py": "x"})
    junction(root / "out", outside)
    junction(root / "loop", root)
    try:
        report = scan(root)
        with pytest.raises(AppError):
            safe_path(root.resolve(), "out/secret.txt")
    finally:
        os.rmdir(root / "out")
        os.rmdir(root / "loop")
    assert set(by_path(report)) == {"", "a.py"} and report.skipped.symlink == 2


def test_limits(tmp_path):
    write_files(tmp_path, {f"f{i}.py": "x = 1\n" for i in range(10)} | {"a/b/c/d.py": "x"})
    report = scan(tmp_path, max_files=4)
    assert report.truncated and report.skipped.file_limit == 6 + 1
    report = scan(tmp_path, max_depth=2)
    assert report.truncated and report.skipped.depth == 1


def test_large_file_is_extrapolated(tmp_path):
    write_files(tmp_path, {"big.py": "value = 1\n" * 10_000})
    whole = by_path(scan(tmp_path))["big.py"]
    part = by_path(scan(tmp_path, max_file_bytes=10_000))["big.py"]
    assert not whole.truncated and part.truncated
    assert abs(part.tokens / whole.tokens - 1) < 0.05


def test_total_read_limit(tmp_path):
    write_files(tmp_path, {"a.py": "x" * 100, "b.py": "y" * 350})
    report = scan(tmp_path, max_total_read_bytes=50)
    node = by_path(report)["b.py"]
    assert report.truncated and (node.token_method, node.tokens) == ("size_estimate", 100)


def test_decoding():
    assert decode("привет".encode("utf-16")) == ("привет", False)
    assert decode(b"\xef\xbb\xbfabc") == ("abc", False)
    assert decode(b"ab\0c") == (None, False)
    assert decode("привет".encode("cp1251"))[1] is True
    assert decode("привет".encode()[:-1], cut=True) == ("приве", False)


def test_unreadable_file(tmp_path, monkeypatch):
    write_files(tmp_path, {"locked.py": "x" * 35, "ok.py": "x"})
    real = scanner.read_head

    def fake(path, limit):
        if str(path).endswith("locked.py"):
            raise PermissionError
        return real(path, limit)

    monkeypatch.setattr(scanner, "read_head", fake)
    report = scan(tmp_path)
    assert report.skipped.permission == 1 and report.skipped.samples[0].path == "locked.py"
    assert by_path(report)["locked.py"].token_method == "size_estimate"


def test_cloud_placeholder_is_not_read(tmp_path, monkeypatch):
    write_files(tmp_path, {"cloud.py": "x" * 35})
    monkeypatch.setattr(scanner, "_is_cloud", lambda info: True)
    monkeypatch.setattr(scanner, "read_head", lambda *a: pytest.fail("прочитан облачный файл"))
    report = scan(tmp_path)
    assert report.skipped.cloud_placeholder == 1 and by_path(report)["cloud.py"].tokens == 10


@pytest.mark.parametrize("path", [
    "", "/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a/..", "a\0b", "C:/Windows/win.ini",
    "..\\x", "//server/share/x", "a.py:stream",
])
def test_safe_path_rejects(tmp_path, path):
    if sys.platform != "win32" and path in ("C:/Windows/win.ini", "..\\x", "a.py:stream"):
        pytest.skip("обычное имя файла в POSIX")
    with pytest.raises(AppError) as error:
        safe_path(tmp_path.resolve(), path)
    assert error.value.code == "bad_path"


def test_safe_path_rejects_link_outside(tmp_path):
    root = write_files(tmp_path / "root", {"a.py": "x"}).resolve()
    symlink(root / "link.py", tmp_path / "secret.py")
    with pytest.raises(AppError):
        safe_path(root, "link.py")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="нет FIFO")
def test_fifo_is_special(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    assert scan(tmp_path).skipped.special == 1
