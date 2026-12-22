"""Offline token counting.

The default is a regex-based estimate whose weights were fitted against
``o200k_base``. Exact counting is used only when ``tiktoken`` is installed and
its dictionary is already on disk: nothing here ever touches the network.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path
from typing import Callable

from .models import TokenMode

ENCODING = "o200k_base"
ENCODING_URL = "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken"
ENCODING_SHA256 = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
_CHUNK = 100_000

_PIECE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_DIGITS = re.compile(r"\d{1,3}", re.ASCII)
_PUNCT = re.compile(r"[!-/:-@\[-`{-~]+")
_NEWLINE = re.compile(r"\n\s*")
_SPACE_DIGIT = re.compile(r" (?=\d)", re.ASCII)
_CYRILLIC = re.compile(r"[\u0400-\u04ff]+")
_LATIN_EXT = re.compile(r"[\u0080-\u03ff]")
_OTHER = re.compile(r"[\u0500-\U0010ffff]")

# Order: piece, piece of 1-2 letters, digit group, punctuation run, punctuation
# past 2, line break, space before a digit, Cyrillic word, extended Latin, other.
# Non-ASCII text is too rare in dense samples to fit, so its weights are shared.
_PLAIN = (1.120, 0.090, 0.991, 0.520, 0.390, 1.266, 2.590, 1.961, 3.360, 0.772)
_DENSE = (0.866, 0.212, 1.038, 0.944, 0.254, 1.385, 1.206, 1.961, 3.360, 0.772)
# (digit groups + punctuation runs) per word piece above which text is "dense":
# JSON, lock files, CSV, logs. Minified code has a lower ratio but endless lines.
DENSE_RATIO = 1.2
_DENSE_RATIO_LONG_LINES = 0.6
_LONG_LINE = 500


def estimate(text: str) -> int:
    """Approximate token count."""
    if not text:
        return 0
    pieces = [len(p) for p in _PIECE.findall(text)]
    digits = len(_DIGITS.findall(text))
    punct = [len(p) for p in _PUNCT.findall(text)]
    features = (
        len(pieces),
        sum(1 for n in pieces if n <= 2),
        digits,
        len(punct),
        sum(n - 2 for n in punct if n > 2),
        len(_NEWLINE.findall(text)),
        len(_SPACE_DIGIT.findall(text)),
    )
    foreign = 0
    if not text.isascii():
        extra = (
            len(_CYRILLIC.findall(text)),
            len(_LATIN_EXT.findall(text)),
            len(_OTHER.findall(text)),
        )
        foreign = sum(extra)
        features += extra
    long_lines = len(text) > _LONG_LINE * (text.count("\n") + 1)
    ratio = _DENSE_RATIO_LONG_LINES if long_lines else DENSE_RATIO
    dense = digits + len(punct) > ratio * (len(pieces) + foreign)
    weights = _DENSE if dense else _PLAIN
    return max(1, round(sum(f * w for f, w in zip(features, weights))))


class Tokenizer:
    """Counts tokens and says how it does it."""

    def __init__(self, mode: TokenMode, reason: str, count: Callable[[str], int]) -> None:
        self.mode = mode
        self.reason = reason
        self.count = count


def cached_dictionary() -> tuple[Path | None, str]:
    """Locate a valid dictionary in tiktoken's cache, or explain why there is none."""
    for variable in ("TIKTOKEN_CACHE_DIR", "DATA_GYM_CACHE_DIR"):
        if variable in os.environ:
            folder = os.environ[variable]
            if not folder:
                return None, f"кеш tiktoken отключён переменной {variable}"
            break
    else:
        folder = os.path.join(tempfile.gettempdir(), "data-gym-cache")
    path = Path(folder) / hashlib.sha1(ENCODING_URL.encode()).hexdigest()
    try:
        data = path.read_bytes()
    except OSError:
        return None, "словаря tiktoken нет в локальном кеше"
    # tiktoken would delete a corrupted file and download it again.
    if hashlib.sha256(data).hexdigest() != ENCODING_SHA256:
        return None, "словарь tiktoken в кеше повреждён"
    return path, ""


def _refuse_network(*_args: object, **_kwargs: object) -> bytes:
    raise RuntimeError("network access is disabled")


def _load_exact() -> tuple[Callable[[str], int] | None, str]:
    path, problem = cached_dictionary()
    if path is None:
        return None, problem
    try:
        import tiktoken
        import tiktoken.load as loader
    except Exception:  # a broken binary wheel must not stop the tool
        return None, "пакет tiktoken не установлен или не загружается"
    original = getattr(loader, "read_file", None)
    if original is None:
        return None, "версия tiktoken не поддерживается"
    loader.read_file = _refuse_network
    try:
        encoding = tiktoken.get_encoding(ENCODING)
        encoding.encode("probe")
    except Exception:
        return None, "tiktoken не смог загрузить словарь из кеша"
    finally:
        loader.read_file = original

    def count(text: str) -> int:
        return sum(
            len(encoding.encode(text[i : i + _CHUNK], disallowed_special=()))
            for i in range(0, len(text), _CHUNK)
        )

    return count, ""


def create_tokenizer() -> Tokenizer:
    count, problem = _load_exact()
    if count is not None:
        return Tokenizer("tiktoken", f"словарь {ENCODING} из локального кеша", count)
    return Tokenizer("approx", f"локальная оценка: {problem}", estimate)
