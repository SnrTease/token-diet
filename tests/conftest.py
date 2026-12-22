from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tokendiet.models import Limits
from tokendiet.scanner import Scanner
from tokendiet.tokenizer import Tokenizer, estimate

APPROX = Tokenizer("approx", "test", estimate)


def write_files(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return root


def scan(root: Path, **limits: int):
    return Scanner(root, APPROX, Limits(**limits)).scan()


def by_path(report):
    return {n.path: n for n in report.nodes}


def symlink(link: Path, target: Path, is_dir: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except OSError:
        pytest.skip("нет прав на создание symlink")


def junction(link: Path, target: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("junction есть только в Windows")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
