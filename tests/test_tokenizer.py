import hashlib
import json
import sys
import types

import pytest

from tokendiet import tokenizer
from tokendiet.tokenizer import ENCODING_URL, create_tokenizer, estimate

KEY = hashlib.sha1(ENCODING_URL.encode()).hexdigest()


def test_empty_and_minimum():
    assert estimate("") == 0
    assert estimate("a") >= 1


# Reference counts were measured with tiktoken 0.14.0, o200k_base.
@pytest.mark.parametrize("text, exact", [
    ("def total(items: list[Item]) -> int:\n    return sum(item.price for item in items)\n" * 40, 840),
    ("Скелет показывает сигнатуры функций и классов без тела. " * 40, 561),
    (json.dumps([{"id": i, "sku": f"SKU-{i:05}", "price": i * 1.5} for i in range(200)]), 4601),
])
def test_close_to_reference(text, exact):
    assert abs(estimate(text) / exact - 1) < 0.20


def test_grows_with_text():
    counts = [estimate("value = compute(item)\n" * n) for n in (1, 10, 100, 1000)]
    assert counts == sorted(counts) and counts[-1] > 900 * counts[0] / 1.5


def test_large_input_is_fast_enough():
    assert estimate("x = {'a': 1}\n" * 160_000) > 500_000


@pytest.fixture
def fake_tiktoken(monkeypatch):
    """A tiktoken stand-in that records any attempt to load or download."""
    calls = []
    loader = types.ModuleType("tiktoken.load")
    loader.read_file = lambda url: calls.append(url) or b""
    package = types.ModuleType("tiktoken")
    package.load = loader

    def get_encoding(name):
        calls.append(name)
        loader.read_file("https://example.invalid")

    package.get_encoding = get_encoding
    monkeypatch.setitem(sys.modules, "tiktoken", package)
    monkeypatch.setitem(sys.modules, "tiktoken.load", loader)
    return types.SimpleNamespace(calls=calls, loader=loader, package=package)


def test_no_cache_means_no_tiktoken(monkeypatch, tmp_path, fake_tiktoken):
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(tmp_path))
    result = create_tokenizer()
    assert result.mode == "approx" and "кеше" in result.reason
    assert fake_tiktoken.calls == []


def test_empty_cache_variable_means_no_tiktoken(monkeypatch, fake_tiktoken):
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", "")
    assert create_tokenizer().mode == "approx"
    assert fake_tiktoken.calls == []


def test_corrupted_dictionary_is_left_alone(monkeypatch, tmp_path, fake_tiktoken):
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(tmp_path))
    (tmp_path / KEY).write_bytes(b"broken")
    result = create_tokenizer()
    assert result.mode == "approx" and "повреждён" in result.reason
    assert (tmp_path / KEY).read_bytes() == b"broken"
    assert fake_tiktoken.calls == []


def test_download_attempt_is_blocked(monkeypatch, tmp_path, fake_tiktoken):
    monkeypatch.setattr(tokenizer, "cached_dictionary", lambda: (tmp_path, ""))
    original = fake_tiktoken.loader.read_file
    assert create_tokenizer().mode == "approx"
    assert fake_tiktoken.calls == ["o200k_base"]  # the URL never reached the loader
    assert fake_tiktoken.loader.read_file is original


def test_exact_mode(monkeypatch, tmp_path, fake_tiktoken):
    monkeypatch.setattr(tokenizer, "cached_dictionary", lambda: (tmp_path, ""))
    encoding = types.SimpleNamespace(encode=lambda text, **_: text.split())
    fake_tiktoken.package.get_encoding = lambda name: encoding
    result = create_tokenizer()
    assert result.mode == "tiktoken" and result.count("a b c") == 3
