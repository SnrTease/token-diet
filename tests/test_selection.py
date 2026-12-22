"""One set of vectors for both implementations of the selection rule."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import tokendiet
from tokendiet.models import DATA_PRESET_MIN_TOKENS, Node, Selection
from tokendiet.scanner import excluded_files

VECTORS = json.loads(Path(__file__).with_name("selection_vectors.json").read_text(encoding="utf-8"))
PAGE = Path(tokendiet.__file__).parent / "static" / "index.html"


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_python(case):
    assert VECTORS["data_min_tokens"] == DATA_PRESET_MIN_TOKENS
    node = Node(id=1, parent=0, name="x", kind="file", **case["file"])
    assert bool(excluded_files([node], Selection(**case["selection"]))) is case["excluded"]


@pytest.mark.skipif(not shutil.which("node"), reason="node не установлен")
def test_javascript(tmp_path):
    source = re.search(
        r"/\* selection:start \*/(.*?)/\* selection:end \*/", PAGE.read_text(encoding="utf-8"), re.S)[1]
    script = tmp_path / "check.js"
    script.write_text(
        source + f"\nconst v = {json.dumps(VECTORS)};\n"
        "console.log(JSON.stringify(v.cases.map(c => decideExcluded(c.file, c.selection, v.data_min_tokens))));",
        encoding="utf-8")
    result = subprocess.run(["node", str(script)], capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(result.stdout) == [c["excluded"] for c in VECTORS["cases"]]
