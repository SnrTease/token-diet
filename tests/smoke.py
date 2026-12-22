"""End-to-end check against a real process: python tests/smoke.py"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.search(r'__version__ = "(.+)"', (ROOT / "tokendiet/__init__.py").read_text(encoding="utf-8"))[1]
FILES = {
    "package-lock.json": '{"a": "b"}\n' * 400,
    "logs/dev.log": "2025-01-01 INFO started\n" * 200,
    "src/orders.py": "class Orders:\n    def total(self, items: list[int]) -> int:\n        return sum(items)\n",
    "src/cart.ts": "export function add(id: string): void { console.log(id) }\n",
    ".claudeignore": "# mine\nsecret.txt\n",
}


def call(url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, str]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {
        "Content-Type": "application/json", "X-Tokendiet-Action": "1", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def check(condition: bool, label: str) -> None:
    if not condition:
        raise AssertionError(label)
    print(f"ok  {label}")


def run(url: str, project: Path) -> None:
    def api(path: str, body: dict | None = None, **kw) -> tuple[int, dict]:
        status, text = call(f"{url}api/{path}", body, **kw)
        return status, json.loads(text)

    status, page = call(url)
    check(status == 200 and "<title>tokendiet</title>" in page, "page")
    check(api("meta")[1]["version"] == VERSION, "meta")
    check(api("scan", {}, headers={"Origin": "null"})[0] == 403, "null origin refused")
    report = api("scan", {})[1]
    scan = report["scan_id"]
    check({"src/orders.py", "logs/dev.log"} <= {n["path"] for n in report["nodes"]}, "scan")
    for path, expected in (("src/orders.py", "def total"), ("src/cart.ts", "function add")):
        text = api("skeleton/file", {"scan_id": scan, "path": path})[1]["text"]
        check(expected in text, f"skeleton {path}")
    check(api("skeleton/file", {"scan_id": scan, "path": "../x.py"})[0] == 400, "traversal refused")
    selection = {"presets": ["lockfiles", "logs"]}
    project_md = api("skeleton/project", {"scan_id": scan, "selection": selection})[1]
    check(project_md["files_included"] == 2, "project skeleton")
    request = {"scan_id": scan, "target": ".claudeignore", "selection": selection}
    preview = api("ignore/preview", request)[1]
    check(preview["tokens_after"] < preview["tokens_before"], "preview")
    write = request | {"base_sha256": preview["base_sha256"], "result_sha256": preview["result_sha256"], "confirm": True}
    check(api("ignore/write", write)[0] == 200, "write")
    content = (project / ".claudeignore").read_text(encoding="utf-8")
    check(content.startswith(FILES[".claudeignore"]) and "package-lock.json" in content, "append only")
    status, body = api("ignore/write", write)
    check((status, body["error"]["code"]) == (409, "ignore_conflict"), "conflict")
    covered = {n["path"] for n in api("scan", {})[1]["nodes"] if n["covered_by"]}
    check({"package-lock.json", "logs"} <= covered, "rescan sees new rules")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tokendiet-smoke-") as folder:
        project = Path(folder).resolve()
        for name, content in FILES.items():
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode())
        process = subprocess.Popen(
            [sys.executable, "-m", "tokendiet", str(project), "--no-open"], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        watchdog = threading.Timer(60, process.kill)
        watchdog.start()
        try:
            line = process.stdout.readline()  # type: ignore[union-attr]
            found = re.search(r"http://127\.0\.0\.1:\d+/", line)
            if not found:
                raise AssertionError(f"server did not start: {line!r}")
            run(found[0], project)
        finally:
            watchdog.cancel()
            process.kill()
            process.wait(10)
    print("smoke ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
