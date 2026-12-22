import base64
import hashlib
import re

import pytest
from fastapi.testclient import TestClient

from conftest import APPROX, symlink, write_files
from tokendiet import app as app_module
from tokendiet.app import create_app, load_page

PORT = 7431
BASE = f"http://127.0.0.1:{PORT}"
ACTION = {"X-Tokendiet-Action": "1"}


@pytest.fixture
def root(tmp_path):
    return write_files(tmp_path / "demo", {
        "src/a.py": "def f(x: int) -> int:\n    return x\n" * 20, "package-lock.json": "{}\n" * 90,
        "notes.txt": "hi", "logo.png": b"\0",
    })


@pytest.fixture
def client(root):
    return TestClient(
        create_app(root, PORT, APPROX), base_url=BASE, headers=ACTION, raise_server_exceptions=False)


@pytest.fixture
def scan_id(client):
    return client.post("/api/scan", json={}).json()["scan_id"]


def code(response):
    body = response.json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message", "details"}
    return response.status_code, body["error"]["code"]


@pytest.mark.parametrize("headers, expected", [
    ({"Host": "evil.example"}, "forbidden_host"),
    ({"Host": "127.0.0.1:9999"}, "forbidden_host"),
    ({"Host": "127.0.0.1"}, "forbidden_host"),
    ({"Host": f"127.0.0.1.evil.example:{PORT}"}, "forbidden_host"),
    ({"Origin": "null"}, "forbidden_origin"),
    ({"Origin": "https://evil.example"}, "forbidden_origin"),
    ({"Origin": "http://127.0.0.1:9999"}, "forbidden_origin"),
    ({"Origin": f"https://127.0.0.1:{PORT}"}, "forbidden_origin"),
    ({"Sec-Fetch-Site": "cross-site"}, "forbidden_origin"),
    ({"Sec-Fetch-Site": "same-site"}, "forbidden_origin"),
    ({"X-Tokendiet-Action": "0"}, "missing_action_header"),
])
def test_foreign_requests_are_refused(client, headers, expected):
    assert code(client.post("/api/scan", json={}, headers=headers)) == (403, expected)
    if expected != "missing_action_header":
        assert code(client.get("/api/meta", headers=headers)) == (403, expected)


@pytest.mark.parametrize("headers", [
    {}, {"Origin": BASE}, {"Origin": f"http://localhost:{PORT}", "Host": f"localhost:{PORT}"},
    {"Sec-Fetch-Site": "same-origin"},
])
def test_own_requests_pass(client, headers):
    assert client.post("/api/scan", json={}, headers=headers).status_code == 200


def test_action_header_is_required_everywhere(root):
    bare = TestClient(create_app(root, PORT, APPROX), base_url=BASE)
    for path in ("scan", "skeleton/file", "skeleton/project", "ignore/preview", "ignore/write"):
        assert code(bare.post(f"/api/{path}", json={})) == (403, "missing_action_header")


def test_body_rules(client):
    form = client.post("/api/scan", content="{}", headers={"Content-Type": "text/plain"})
    assert code(form) == (422, "invalid_request")
    json_type = {"Content-Type": "application/json"}
    big = client.post("/api/scan", content=b" " * (2 * 1024 * 1024 + 1), headers=json_type)
    assert code(big) == (413, "payload_too_large")
    chunked = client.post("/api/scan", content=iter([b"{}"]), headers=json_type)
    assert code(chunked) == (422, "invalid_request")


def test_security_headers_on_every_response(client):
    for response in (client.get("/"), client.get("/api/meta"), client.get("/nope"),
                     client.get("/", headers={"Host": "evil.example"})):
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["cache-control"] == "no-store"
        policy = response.headers["content-security-policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy and "http" not in policy
        assert "access-control-allow-origin" not in response.headers


def test_docs_pages_are_disabled(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert code(client.get(path)) == (404, "not_found")


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_csp_matches_the_page(tmp_path, newline):
    source = app_module.STATIC.read_text(encoding="utf-8").replace("\n", newline)
    copy = tmp_path / "index.html"
    copy.write_bytes(source.encode("utf-8"))
    page, policy = load_page(copy)
    assert b"\r" not in page
    for tag in ("script", "style"):
        blocks = re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", page.decode(), re.S)
        assert len(blocks) == 1
        digest = base64.b64encode(hashlib.sha256(blocks[0].encode()).digest()).decode()
        assert f"{tag}-src 'sha256-{digest}'" in policy


def test_scan_and_meta(client, root):
    meta = client.get("/api/meta").json()
    assert meta["root_name"] == "demo" and meta["token_mode"] == "approx"
    response = client.post("/api/scan", json={})
    assert str(root.parent) not in response.text and "demo" in response.text
    assert {n["path"] for n in response.json()["nodes"]} >= {"", "src", "src/a.py"}


def test_file_skeleton(client, scan_id):
    body = client.post("/api/skeleton/file", json={"scan_id": scan_id, "path": "src/a.py"}).json()
    assert body["accuracy"] == "ast" and "def f(x: int) -> int: ..." in body["text"]
    assert body["skeleton_tokens"] < body["source_tokens"]


@pytest.mark.parametrize("path, expected", [
    ("../secret.py", (400, "bad_path")), ("/etc/passwd", (400, "bad_path")),
    ("src/../src/a.py", (400, "bad_path")), ("src", (404, "not_found")),
    ("missing.py", (404, "not_found")), ("logo.png", (404, "not_found")), ("", (422, "invalid_request")),
])
def test_bad_skeleton_paths(client, scan_id, path, expected):
    assert code(client.post("/api/skeleton/file", json={"scan_id": scan_id, "path": path})) == expected


def test_file_swapped_for_link_after_scan(client, scan_id, root):
    outside = root.parent / "secret.py"
    outside.write_text("def secret(): pass")
    (root / "src/a.py").unlink()
    symlink(root / "src/a.py", outside)
    response = client.post("/api/skeleton/file", json={"scan_id": scan_id, "path": "src/a.py"})
    assert code(response) == (400, "bad_path") and "secret()" not in response.text


def test_project_skeleton(client, scan_id):
    body = client.post("/api/skeleton/project", json={
        "scan_id": scan_id, "selection": {"presets": ["lockfiles"]}}).json()
    assert body["files_included"] == 1 and "package-lock.json" not in body["markdown"]


def test_ignore_flow(client, scan_id, root):
    request = {"scan_id": scan_id, "target": ".claudeignore", "selection": {"presets": ["lockfiles"]}}
    preview = client.post("/api/ignore/preview", json=request).json()
    assert preview["added_rules"] == ["package-lock.json"] and not (root / ".claudeignore").exists()
    confirm = request | {k: preview[k] for k in ("base_sha256", "result_sha256")}
    assert code(client.post("/api/ignore/write", json=confirm)) == (422, "invalid_request")
    confirm["confirm"] = True
    assert client.post("/api/ignore/write", json=confirm).json()["created"] is True
    assert (root / ".claudeignore").read_text(encoding="utf-8") == preview["result_text"]
    assert code(client.post("/api/ignore/write", json=confirm)) == (409, "ignore_conflict")


@pytest.mark.parametrize("change", [
    {"target": ".gitignore"}, {"target": "../.claudeignore"}, {"extra": 1},
    {"selection": {"presets": ["nope"]}}, {"selection": {"exclude": ["a"], "include": ["a"]}},
])
def test_invalid_ignore_requests(client, scan_id, change):
    request = {"scan_id": scan_id, "target": ".claudeignore", "selection": {}} | change
    assert code(client.post("/api/ignore/preview", json=request)) == (422, "invalid_request")


def test_stale_scan(client, scan_id):
    client.post("/api/scan", json={})
    response = client.post("/api/skeleton/file", json={"scan_id": scan_id, "path": "src/a.py"})
    assert code(response) == (409, "stale_scan")


def test_parallel_scan_is_refused(client):
    lock = client.app.state.session.scan_lock
    with lock:
        assert code(client.post("/api/scan", json={})) == (409, "scan_in_progress")


def test_internal_error_hides_details(client, monkeypatch, root):
    def explode(self):
        raise RuntimeError(str(root))

    monkeypatch.setattr(app_module.Scanner, "scan", explode)
    response = client.post("/api/scan", json={})
    assert code(response) == (500, "internal") and "demo" not in response.text
