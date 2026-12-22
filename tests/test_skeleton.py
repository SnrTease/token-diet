import pytest

from tokendiet.skeleton import (
    extract_js, extract_python, fenced, file_skeleton, project_skeleton, render_tree,
)

PY = '''
"""Module docs."""
import os
from typing import overload

TIMEOUT = 30
API_KEY = "sk-live-0123456789abcdef"
BANNER = "a very long banner that nobody needs to see in a skeleton"
RETRIES: int = 3

@app.get("/orders/{id}")
async def get_order(id: int, *, full: bool = False, tags=DEFAULT) -> dict[str, "Order"]:
    """Return one order.

    Details.
    """
    return await load(id)

class Repo(Base, metaclass=Meta):
    """Storage."""
    name: str
    def __init__(self, db, /, *args: int, **kw) -> None:
        self.db = db
    class Inner(Exception):
        pass

if TYPE_CHECKING:
    from x import y
'''


def test_python_signatures():
    result = extract_python(PY)
    assert result.status == "ok"
    for line in (
        "import os", "TIMEOUT = 30", "API_KEY = ...", "BANNER = ...", "RETRIES: int = 3",
        "@app.get('/orders/{id}')",
        "async def get_order(id: int, *, full: bool = False, tags=...) -> dict[str, 'Order']: ...",
        "class Repo(Base, metaclass=Meta):", "    name: str",
        "    def __init__(self, db, /, *args: int, **kw) -> None: ...",
        "    class Inner(Exception): ...", "from x import y",
    ):
        assert line in result.text.splitlines(), line
    assert "Return one order" not in result.text and "sk-live" not in result.text


def test_python_docstrings_keep_first_line():
    text = extract_python(PY, docstrings=True).text
    assert '"""Return one order."""' in text and "Details" not in text
    compile(text, "skeleton", "exec")


@pytest.mark.parametrize("source, reason", [
    ("def broken(:\n", "syntax_error:1"), ("a\0b", None), ("(" * 5000 + ")" * 5000, None),
    ("x = " + "-" * 100_000 + "1", None),
])
def test_python_failures_are_reported(source, reason):
    result = extract_python(source)
    assert result.status == "failed" and result.reason
    if reason:
        assert result.reason == reason


TS = r'''
import React, { useState } from "react";
export type Mode = "a" | "b"
export interface Props { items: Item[]; onPay(id: string): Promise<void> }
const re = /[/"'`]{2}/g, k = "x";
const TOKEN = "sk-live-0123456789abcdef";
export const total = (items: Item[]): number => items.reduce((a, b) => a + b.price, 0);
export default function Checkout<T extends object>({ items }: Props): JSX.Element {
  const s = `a ${items.map(i => `${i.id}}`)} {`;
  return <div className="x">Don't {items.length > 0 ? <b>it's {"}"}</b> : null}</div>;
}
// a comment with { an open brace
export class Api<T> extends Base implements X {
  private readonly url: string = "/api";
  static async get<T>(id: string, o: { a: number } = { a: 1 }): Promise<{ ok: boolean }> { return go() }
  handler = async (e: Event) => { if (e) { return } }
  get size(): number { return 1 / 2 / 3 }
}
function over(a: string): void
function over(a: any) { return }
enum Color { Red = 1, Blue }
'''


def test_typescript_signatures():
    result = extract_js(TS)
    assert result.status == "ok"
    for line in (
        'import React, { useState } from "react"', 'export type Mode = "a" | "b"',
        "export interface Props { items: Item[]; onPay(id: string): Promise<void> }",
        'const TOKEN = "…"', "export const total = (items: Item[]): number => …",
        "export default function Checkout<T extends object>({ items }: Props): JSX.Element { … }",
        "export class Api<T> extends Base implements X {",
        '  private readonly url: string = "/api"',
        "  static async get<T>(id: string, o: { a: number } = { a: 1 }): Promise<{ ok: boolean }>",
        "  handler = async (e: Event) => …", "  get size(): number",
        "function over(a: string): void", "function over(a: any) { … }",
        "enum Color { Red = 1, Blue }",
    ):
        assert line in result.text.splitlines(), line
    assert "reduce" not in result.text and "sk-live" not in result.text


def test_unbalanced_js_is_partial():
    result = extract_js("export function a() { if (x) {\n")
    assert (result.status, result.reason) == ("partial", "unbalanced_brackets")


@pytest.mark.parametrize("source", [
    "(<a " * 20_000, "x\n\n" * 60_000, "{<a>" * 300, "`${" * 5_000, "'\n" * 80_000, "const a=" * 20_000,
    "", "/*", "`", "<", "@", "class", "export",
])
def test_hostile_js_terminates(source):
    assert extract_js(source).status in {"ok", "partial", "failed"}


def test_large_js_is_refused():
    assert extract_js("a;" * 300_000).reason == "too_large"


def test_file_skeleton_labels():
    count = len
    assert file_skeleton("a.py", "def f(): pass\n", count).accuracy == "ast"
    assert file_skeleton("a.ts", "function f() {}", count).accuracy == "heuristic"
    go = file_skeleton("a.go", "func f() {}", count)
    assert (go.accuracy, go.status) == ("unsupported", "failed")


def test_fence_is_longer_than_content():
    assert fenced("a\n````\nb").startswith("`````\n")


def test_tree_orders_folders_first_and_escapes_names():
    assert render_tree(["z.py", "a/b.py", "a/x\u202egnp.py"]).splitlines() == [
        "a/", "  b.py", "  x\\u202Egnp.py", "z.py"]


def test_project_skeleton():
    sources = {"src/a.py": "def f(x: int) -> int:\n    return x * 2\n" * 30, "src/bad.py": "def (", "m.go": "x"}
    result = project_skeleton("my app", [*sources, "README.md"], list(sources), sources.get, len)
    assert (result.files_included, result.files_failed, result.files_unsupported) == (1, 1, 1)
    assert "README.md" in result.markdown and "## src/a.py" in result.markdown
    assert result.source_tokens == len(sources["src/a.py"])
    assert result.skeleton_tokens == len(result.markdown)
    assert result.filename == "my-app-skeleton.md"
