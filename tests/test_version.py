import tomllib
from pathlib import Path

import tokendiet


def test_versions_match():
    project = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == tokendiet.__version__
