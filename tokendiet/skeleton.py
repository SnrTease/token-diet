"""Code skeletons: signatures without bodies.

Python goes through the built-in ``ast``. JavaScript and TypeScript go through a
small bracket-counting scanner; its output is always labelled ``heuristic``.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass
from typing import Callable, Iterable, Literal

from .models import FileSkeleton, ProjectSkeleton, saved_percent

MAX_PROJECT_FILES = 2_000
MAX_MARKDOWN_CHARS = 2 * 1024 * 1024
MAX_LITERAL = 40
# The JS scanner walks text character by character; larger files are bundles anyway.
MAX_HEURISTIC_CHARS = 512 * 1024
MAX_JSX_FAILURES = 50
_SECRET_LIKE = re.compile(r"(?=[^\d]*\d)(?=[^A-Za-z]*[A-Za-z])[\w+/=.:-]{16,}")


def _hidden(text: str) -> bool:
    """Long literals waste tokens; key-like ones may be credentials."""
    return len(text) > MAX_LITERAL or _SECRET_LIKE.fullmatch(text) is not None

LANGUAGES = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
}
FENCE = {"python": "python", "javascript": "js", "typescript": "ts"}
ACCURACY = {"python": "ast", "javascript": "heuristic", "typescript": "heuristic"}


@dataclass(frozen=True)
class Extracted:
    status: Literal["ok", "partial", "failed"]
    text: str = ""
    reason: str | None = None


# --- Python -----------------------------------------------------------------


class _PythonSkeleton:
    def __init__(self, docstrings: bool) -> None:
        self.docstrings = docstrings
        self.lines: list[str] = []

    def module(self, tree: ast.Module) -> str:
        self._doc(tree, 0)
        self._body(tree.body, 0)
        return "\n".join(self.lines).strip("\n") + ("\n" if self.lines else "")

    def _emit(self, depth: int, text: str) -> None:
        self.lines.append("    " * depth + text)

    def _doc(self, node: ast.AST, depth: int) -> bool:
        if not self.docstrings:
            return False
        doc = ast.get_docstring(node)  # type: ignore[arg-type]
        if not doc or not doc.strip():
            return False
        first = doc.strip().splitlines()[0].replace("\\", "\\\\").replace('"""', "'''")
        # A trailing quote would merge with the closing delimiter.
        self._emit(depth, '"""' + first + (" " if first.endswith('"') else "") + '"""')
        return True

    def _body(self, body: Iterable[ast.stmt], depth: int) -> bool:
        wrote = False
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._gap(depth)
                self._function(node, depth)
            elif isinstance(node, ast.ClassDef):
                self._gap(depth)
                self._class(node, depth)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                self._emit(depth, ast.unparse(node))
            elif isinstance(node, ast.AnnAssign):
                value = f" = {_value(node.value)}" if node.value is not None else ""
                target = ast.unparse(node.target)
                self._emit(depth, f"{target}: {_short(node.annotation)}{value}")
            elif isinstance(node, ast.Assign):
                names = [ast.unparse(t) for t in node.targets if isinstance(t, (ast.Name, ast.Tuple))]
                if not names:
                    continue
                self._emit(depth, f"{' = '.join(names)} = {_value(node.value)}")
            elif type(node).__name__ == "TypeAlias":
                self._emit(depth, ast.unparse(node))
            elif isinstance(node, (ast.If, ast.Try)):
                # TYPE_CHECKING blocks and import fallbacks still declare names.
                branches = [node.body, node.orelse]
                if isinstance(node, ast.Try):
                    branches += [h.body for h in node.handlers] + [node.finalbody]
                for branch in branches:
                    wrote = self._body(branch, depth) or wrote
                continue
            else:
                continue
            wrote = True
        return wrote

    def _gap(self, depth: int) -> None:
        if depth == 0 and self.lines and self.lines[-1] != "":
            self.lines.append("")

    def _decorators(self, node: ast.AST, depth: int) -> None:
        for decorator in node.decorator_list:  # type: ignore[attr-defined]
            self._emit(depth, "@" + _short(decorator))

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, depth: int) -> None:
        self._decorators(node, depth)
        prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
        returns = f" -> {_short(node.returns)}" if node.returns is not None else ""
        head = f"{prefix} {node.name}{_type_params(node)}({_arguments(node.args)}){returns}:"
        if self.docstrings and ast.get_docstring(node):
            self._emit(depth, head)
            self._doc(node, depth + 1)
            self._emit(depth + 1, "...")
        else:
            self._emit(depth, head + " ...")

    def _class(self, node: ast.ClassDef, depth: int) -> None:
        self._decorators(node, depth)
        bases = [_short(b) for b in node.bases]
        bases += [f"{k.arg}={_short(k.value)}" if k.arg else f"**{_short(k.value)}" for k in node.keywords]
        inherit = f"({', '.join(bases)})" if bases else ""
        self._emit(depth, f"class {node.name}{_type_params(node)}{inherit}:")
        mark = len(self.lines)
        has_doc = self._doc(node, depth + 1)
        has_body = self._body(node.body, depth + 1)
        if not has_doc and not has_body:
            del self.lines[mark:]
            self.lines[-1] += " ..."


class _HideLongStrings(ast.NodeTransformer):
    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        value = node.value
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        if isinstance(value, str) and _hidden(value):
            return ast.copy_location(ast.Constant(value=...), node)
        return node


def _short(node: ast.AST) -> str:
    """Unparse an expression without long literals: they may carry secrets."""
    return ast.unparse(_HideLongStrings().visit(node))


def _value(node: ast.AST) -> str:
    """Keep only short plain constants; everything else becomes ``...``."""
    inner = node.operand if isinstance(node, ast.UnaryOp) else node
    if isinstance(inner, ast.Constant):
        text = _short(node)
        return text if len(text) <= MAX_LITERAL else "..."
    if isinstance(inner, (ast.Tuple, ast.List, ast.Dict)) and not getattr(
        inner, "elts", getattr(inner, "keys", None)
    ):
        return ast.unparse(inner)
    return "..."


def _type_params(node: ast.AST) -> str:
    params = getattr(node, "type_params", None)
    return "[" + ", ".join(ast.unparse(p) for p in params) + "]" if params else ""


def _arguments(args: ast.arguments) -> str:
    def one(arg: ast.arg, default: ast.AST | None = None, star: str = "") -> str:
        text = star + arg.arg
        if arg.annotation is not None:
            text += ": " + _short(arg.annotation)
        if default is not None:
            text += (" = " if arg.annotation is not None else "=") + _value(default)
        return text

    positional = [*args.posonlyargs, *args.args]
    defaults: list[ast.AST | None] = [None] * (len(positional) - len(args.defaults))
    defaults += args.defaults
    parts = [one(a, d) for a, d in zip(positional, defaults)]
    if args.posonlyargs:
        parts.insert(len(args.posonlyargs), "/")
    if args.vararg:
        parts.append(one(args.vararg, star="*"))
    elif args.kwonlyargs:
        parts.append("*")
    parts += [one(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults)]
    if args.kwarg:
        parts.append(one(args.kwarg, star="**"))
    return ", ".join(parts)


def extract_python(source: str, docstrings: bool = False) -> Extracted:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in foreign code
            tree = ast.parse(source)
        return Extracted("ok", _PythonSkeleton(docstrings).module(tree))
    except SyntaxError as exc:
        return Extracted("failed", reason=f"syntax_error:{exc.lineno or 0}")
    except (RecursionError, MemoryError):
        return Extracted("failed", reason="too_complex")
    except ValueError:
        return Extracted("failed", reason="invalid_source")


# --- JavaScript / TypeScript ------------------------------------------------

_OPEN = {"{": "}", "(": ")", "[": "]"}
_CLOSE = set(_OPEN.values())
# A slash after one of these starts a regex literal, not a division.
_REGEX_BEFORE = set("(,=:[!&|?{};+-*%~^<>") | {""}
_REGEX_WORDS = {
    "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "do",
    "else", "yield", "await", "instanceof",
}
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_JSX_TAG = re.compile(r"<(?:>|[A-Za-z][\w$.:-]*(?=[\s/>]))")


class _Unbalanced(Exception):
    pass


class _Masker:
    """Blank out strings, comments, regexes and JSX text, keeping offsets.

    The masked copy has the same length, so brackets found in it can be used to
    slice the original source.
    """

    def __init__(self, source: str, jsx: bool) -> None:
        self.src = source
        self.out = list(source)
        self.jsx = jsx
        self.comments: list[tuple[int, int]] = []
        self.jsx_ends: dict[int, int | None] = {}
        self.jsx_failures = 0

    def run(self) -> str:
        self._code(0, None)
        return "".join(self.out)

    def _blank(self, start: int, end: int) -> None:
        for i in range(start, min(end, len(self.out))):
            if self.out[i] != "\n":
                self.out[i] = " "

    def _code(self, i: int, closer: str | None) -> int:
        """Scan code until ``closer`` at depth zero. Returns the index after it."""
        src, n = self.src, len(self.src)
        stack: list[str] = []
        last = ""  # last significant character
        word = ""  # last word, when ``last`` belongs to one
        while i < n:
            c = src[i]
            if c.isspace():
                i += 1
                continue
            two = src[i : i + 2]
            if two == "//" or (two == "#!" and i == 0):
                end = src.find("\n", i)
                end = n if end < 0 else end
                self.comments.append((i, end))
                self._blank(i, end)
                i = end
                continue
            if two == "/*":
                end = src.find("*/", i + 2)
                if end < 0:
                    raise _Unbalanced
                self.comments.append((i, end + 2))
                self._blank(i, end + 2)
                i = end + 2
                continue
            if c in "'\"":
                i = self._string(i, c)
                last, word = "a", ""
                continue
            if c == "`":
                i = self._template(i)
                last, word = "a", ""
                continue
            expression = last in _REGEX_BEFORE or word in _REGEX_WORDS
            if c == "/" and expression:
                i = self._regex(i)
                last, word = "a", ""
                continue
            if c == "<" and self.jsx and expression and _JSX_TAG.match(src, i):
                end = self._jsx(i)
                if end is not None:
                    i = end
                    last, word = "a", ""
                    continue
            match = _WORD.match(src, i)
            if match:
                word = match.group()
                last = "a"
                i = match.end()
                continue
            if c in _OPEN:
                stack.append(_OPEN[c])
            elif c in _CLOSE:
                if not stack:
                    if c == closer:
                        return i + 1
                    raise _Unbalanced
                if stack.pop() != c:
                    raise _Unbalanced
            last, word = c, ""
            i += 1
        if closer is not None or stack:
            raise _Unbalanced
        return i

    def _string(self, i: int, quote: str) -> int:
        j = i + 1
        while j < len(self.src):
            c = self.src[j]
            if c == "\\":
                j += 2
                continue
            if c == quote or c == "\n":
                break
            j += 1
        self._blank(i + 1, j)
        return j + 1

    def _template(self, i: int) -> int:
        j, start = i + 1, i + 1
        while j < len(self.src):
            c = self.src[j]
            if c == "\\":
                j += 2
            elif c == "`":
                self._blank(start, j)
                return j + 1
            elif self.src.startswith("${", j):
                self._blank(start, j)
                j = self._code(j + 2, "}")
                start = j
            else:
                j += 1
        raise _Unbalanced

    def _regex(self, i: int) -> int:
        j, in_class = i + 1, False
        while j < len(self.src) and self.src[j] != "\n":
            c = self.src[j]
            if c == "\\":
                j += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                self._blank(i, j + 1)
                return j + 1
            j += 1
        return i + 1  # a division after all

    def _jsx(self, i: int) -> int | None:
        """Skip one JSX element. Returns None when it does not look like JSX."""
        if i in self.jsx_ends:  # nested retries would be exponential otherwise
            known = self.jsx_ends[i]
            if known is not None:
                self._blank(i, known)
            return known
        if self.jsx_failures >= MAX_JSX_FAILURES:
            return None
        mark, saved, comments = i, self.out[:], len(self.comments)
        try:
            end = self._element(i)
        except _Unbalanced:
            self.out = saved
            del self.comments[comments:]
            self.jsx_failures += 1
            self.jsx_ends[mark] = None
            return None
        self.jsx_ends[mark] = end
        self._blank(mark, end)
        return end

    def _element(self, i: int) -> int:
        src, n, depth = self.src, len(self.src), 0
        while i < n:
            if src.startswith("</", i):
                end = src.find(">", i)
                if end < 0:
                    raise _Unbalanced
                i = end + 1
                depth -= 1
                if depth == 0:
                    return i
            elif src[i] == "<" and _JSX_TAG.match(src, i):
                i, closed = self._tag(i)
                if not closed:
                    depth += 1
                if depth == 0:
                    return i
            elif src[i] == "{":
                i = self._code(i + 1, "}")
            else:
                i += 1
        raise _Unbalanced

    def _tag(self, i: int) -> tuple[int, bool]:
        src, n = self.src, len(self.src)
        i += 1
        while i < n:
            c = src[i]
            if c in "'\"":
                end = src.find(c, i + 1)  # JSX strings may span lines
                if end < 0:
                    raise _Unbalanced
                i = end + 1
            elif c == "{":
                i = self._code(i + 1, "}")
            elif c == ">":
                return i + 1, src[i - 1] == "/"
            elif c in "(;":
                raise _Unbalanced  # a TypeScript generic, not a tag
            else:
                i += 1
        raise _Unbalanced


_MODIFIERS = r"(?:(?:export|default|declare|abstract|async|const)\s+)*"
_DECLARATION = re.compile(
    rf"{_MODIFIERS}(?P<kind>function\b\s*\*?|class\b|interface\b|enum\b|namespace\b|module\b|type\b(?=\s+[\w$]))"
)
_VARIABLE = re.compile(r"(?:export\s+)?(?:declare\s+)?(?:const|let|var)\s+(?!enum\b)")
_REEXPORT = re.compile(r"export\s*(?:type\s*)?(?:\*|\{)")
_CONTINUES = re.compile(r"[{(\[:|&=>,<]|(?:extends|implements|is|keyof|infer)\b|$")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "with", "do", "else", "try"}


class _JsSkeleton:
    def __init__(self, source: str, masked: str, comments: list[tuple[int, int]], docs: bool) -> None:
        self.src = source
        self.mask = masked
        self.docs = docs
        self.doc_ends = {
            self._skip(end): (start, end)
            for start, end in comments
            if docs and source.startswith("/**", start)
        }
        self.pairs = self._match_brackets()
        self.lines: list[str] = []

    def _match_brackets(self) -> dict[int, int]:
        pairs: dict[int, int] = {}
        stack: list[int] = []
        for match in re.finditer(r"[(){}\[\]]", self.mask):
            i = match.start()
            if self.mask[i] in _OPEN:
                stack.append(i)
            elif stack:
                pairs[stack.pop()] = i
        return pairs

    def _skip(self, i: int) -> int:
        while i < len(self.mask) and self.mask[i].isspace():
            i += 1
        return i

    def _clean(self, start: int, end: int) -> str:
        """Original text of a signature: no comments, long strings hidden."""
        text = self.src[start:end]
        text = re.sub(r"/\*.*?\*/|(?<![:'\"])//[^\n]*", "", text, flags=re.S)
        text = re.sub(
            r"(['\"`])((?:\\.|(?!\1).)*)\1",
            lambda m: f"{m[1]}…{m[1]}" if _hidden(m[2]) else m[0],
            text, flags=re.S,
        )
        return re.sub(r"\s+", " ", text).strip().rstrip(";").rstrip()

    def _emit(self, depth: int, text: str) -> None:
        if text:
            self.lines.append("  " * depth + text)

    def _doc(self, i: int, depth: int) -> None:
        span = self.doc_ends.get(i)
        if span:
            for line in self.src[span[0] + 3 : span[1] - 2].splitlines():
                line = line.strip().lstrip("*").strip()
                if line:
                    self._emit(depth, f"/** {line} */")
                    return

    def _statement_end(self, i: int, stop: int) -> int:
        """End of a statement: ``;`` or a newline that cannot continue it."""
        while i < stop:
            c = self.mask[i]
            if c in _OPEN and i in self.pairs:
                i = self.pairs[i] + 1
                continue
            if c == ";":
                return i + 1
            if c == "\n":
                before = self.mask[:i].rstrip()[-1:] if i < 200 else self.mask[i - 200 : i].rstrip()[-1:]
                after = self.mask[self._skip(i) : self._skip(i) + 1]
                if before not in set("=,|&?:+-<(") and after not in set("=|&?:.,+)>"):
                    return i
                i = max(self._skip(i), i + 1)
                continue
            i += 1
        return stop

    def _find_body(self, i: int, stop: int) -> int:
        """First ``{`` that opens a body, skipping parameters and return types."""
        previous = ""
        while i < stop:
            c = self.mask[i]
            if c == "{":
                if previous in set(":|&<,=") or previous == "=>":
                    i = self.pairs.get(i, stop) + 1  # object type
                    previous = "}"
                    continue
                return i
            if c in "([":
                i = self.pairs.get(i, stop) + 1
                previous = ")"
                continue
            if c == ";":
                return i
            if c == "\n" and previous not in set(":|&<,=") | {"=>", ""}:
                following = self._skip(i)
                if not _CONTINUES.match(self.mask, following):
                    return i  # overload or abstract method without a body
                i = following
                continue
            if self.mask.startswith("=>", i):
                previous = "=>"
                i += 2
                continue
            if not c.isspace():
                previous = c
            i += 1
        return stop

    def render(self) -> str:
        self._block(0, len(self.mask), 0)
        return "\n".join(self.lines) + ("\n" if self.lines else "")

    def _block(self, i: int, stop: int, depth: int) -> None:
        while True:
            i = self._skip(i)
            if i >= stop:
                return
            i = max(self._top_level(i, stop, depth), i + 1)

    def _top_level(self, i: int, stop: int, depth: int) -> int:
        mask = self.mask
        if mask[i] == "@":
            return self._decorator(i, stop, depth)
        if re.compile(r"import\b(?!\s*[(.])").match(mask, i) or _REEXPORT.match(mask, i):
            end = self._statement_end(i, stop)
            self._emit(depth, self._clean(i, end))
            return end
        match = _DECLARATION.match(mask, i)
        if match:
            self._doc(i, depth)
            return self._declaration(i, match, stop, depth)
        match = _VARIABLE.match(mask, i)
        if match:
            self._doc(i, depth)
            end = self._statement_end(match.end(), stop)
            self._variable(i, match.end(), end, depth)
            return end
        match = re.compile(r"(?:export\s+default|module\.exports|exports\.[\w$]+)\b").match(mask, i)
        if match:
            end = self._statement_end(match.end(), stop)
            head = self._callable_head(i, match.end(), end)
            text = head or self._clean(i, end)
            self._emit(depth, text if len(text) <= 120 else self._clean(i, match.end()) + " …")
            return end
        return self._statement_end(i, stop)

    def _decorator(self, i: int, stop: int, depth: int) -> int:
        match = re.compile(r"@[\w$.]+\s*").match(self.mask, i)
        if not match:
            return i + 1
        end = match.end()
        if end < stop and self.mask[end] == "(":
            end = self.pairs.get(end, end) + 1
        self._emit(depth, self._clean(i, end))
        return end

    def _declaration(self, i: int, match: re.Match[str], stop: int, depth: int) -> int:
        kind = match.group("kind").split()[0].rstrip("*")
        if kind == "type":
            end = self._statement_end(match.end(), stop)
            self._emit(depth, self._clean(i, end))
            return end
        body = self._find_body(match.end(), stop)
        if body >= stop or self.mask[body] != "{":
            self._emit(depth, self._clean(i, body))
            return body + 1
        close = self.pairs.get(body, stop)
        head = self._clean(i, body)
        if kind == "function":
            self._emit(depth, head + " { … }")
        elif kind in ("interface", "enum"):
            self._emit(depth, head + " " + self._clean(body, close + 1))
        elif kind == "class":
            self._emit(depth, head + " {")
            self._members(body + 1, close, depth + 1)
            self._emit(depth, "}")
        else:
            self._emit(depth, head + " {")
            self._block(body + 1, close, depth + 1)
            self._emit(depth, "}")
        return close + 1

    def _members(self, i: int, stop: int, depth: int) -> None:
        name = re.compile(
            r"(?:(?:public|private|protected|static|readonly|abstract|override|async|get|set|declare|accessor)\s+)*"
            r"\*?\s*(?P<name>#?[A-Za-z_$][\w$]*|\[|['\"])"
        )
        while True:
            i = self._skip(i)
            if i >= stop:
                return
            if self.mask[i] == "@":
                i = self._decorator(i, stop, depth)
                continue
            match = name.match(self.mask, i)
            if not match or match.group("name") in _KEYWORDS:
                i = self._statement_end(i + 1, stop)
                continue
            self._doc(i, depth)
            j = match.end("name")
            if match.group("name") == "[":
                j = self.pairs.get(match.start("name"), j) + 1
            elif match.group("name") in ("'", '"'):
                j = self.mask.find(match.group("name"), j) + 1
            tail = re.compile(r"\s*[?!]?\s*(?:<[^(){};=]*>)?\s*\(").match(self.mask, j)
            if tail:
                body = self._find_body(tail.end() - 1, stop)
                self._emit(depth, self._clean(i, body))
                closed = body < stop and self.mask[body] == "{"
                i = (self.pairs.get(body, stop) if closed else body) + 1
                continue
            end = self._statement_end(j, stop)
            self._variable(i, j, end, depth)
            i = end

    def _callable_head(self, start: int, i: int, end: int) -> str | None:
        """Signature of an arrow function or function expression, else None."""
        assign = re.compile(r"[^=;]*?=(?![=>])\s*").match(self.mask, i, end)
        value = assign.end() if assign else self._skip(i)
        wrapper = re.compile(r"(?:[\w$.]+\s*(?:<[^()]*>)?\(\s*){0,2}").match(self.mask, value, end)
        inner = wrapper.end() if wrapper else value
        for at in dict.fromkeys((value, inner)):
            tail = ")" * self.mask.count("(", value, at)
            if re.compile(r"(?:async\s+)?function\b").match(self.mask, at, end):
                body = self._find_body(self.mask.index("function", at) + 8, end)
                return self._clean(start, body) + " { … }" + tail
            head = re.compile(r"(?:async\s+)?(?:<[^()]*>\s*)?(?P<open>\(|[\w$]+\s*=>)").match(self.mask, at, end)
            if not head:
                continue
            if head.group("open") != "(":
                return self._clean(start, head.end()) + " …" + tail
            close = self.pairs.get(head.end("open") - 1)
            if close is None:
                continue
            arrow = self._arrow(close + 1, end)
            if arrow is not None:
                return self._clean(start, arrow) + " …" + tail
        return None

    def _arrow(self, i: int, end: int) -> int | None:
        """Index after ``=>`` that directly follows parameters and a return type."""
        i = self._skip(i)
        if self.mask.startswith("=>", i):
            return i + 2
        if i >= end or self.mask[i] != ":":
            return None
        i += 1
        while i < end:
            if self.mask.startswith("=>", i):
                return i + 2
            c = self.mask[i]
            if c in _OPEN:
                i = self.pairs.get(i, end) + 1
                continue
            if c in ";=":
                return None
            i += 1
        return None

    def _variable(self, start: int, i: int, end: int, depth: int) -> None:
        head = self._callable_head(start, i, end)
        if head:
            self._emit(depth, head)
            return
        assign = re.compile(r"[^=;]*?=(?![=>])").match(self.mask, i, end)
        if not assign:
            self._emit(depth, self._clean(start, end))
            return
        value = self._clean(assign.end(), end)
        simple = re.fullmatch(r"-?[\d._]+|true|false|null|undefined|(['\"`])[^'\"`]*\1", value)
        self._emit(depth, self._clean(start, assign.end()) + " " + (value if simple else "…"))


def extract_js(source: str, docstrings: bool = False, jsx: bool = True) -> Extracted:
    if len(source) > MAX_HEURISTIC_CHARS:
        return Extracted("failed", reason="too_large")
    try:
        masker = _Masker(source, jsx)
        balanced = True
        try:
            masked = masker.run()
        except _Unbalanced:
            balanced = False
            masked = "".join(masker.out)
        text = _JsSkeleton(source, masked, masker.comments, docstrings).render()
    except RecursionError:
        return Extracted("failed", reason="too_complex")
    if balanced:
        return Extracted("ok", text)
    return Extracted("partial", text, "unbalanced_brackets")


# --- files and projects -----------------------------------------------------


def suffix_of(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def language_of(path: str) -> str | None:
    return LANGUAGES.get(suffix_of(path))


def file_skeleton(
    path: str, source: str, count: Callable[[str], int], docstrings: bool = False
) -> FileSkeleton:
    language = language_of(path)
    if language is None:
        return FileSkeleton(
            path=path, language=None, accuracy="unsupported", status="failed",
            reason="unsupported_language", source_tokens=count(source),
        )
    if language == "python":
        result = extract_python(source, docstrings)
    else:
        result = extract_js(source, docstrings, jsx=not path.lower().endswith((".ts", ".mts", ".cts")))
    before, after = count(source), count(result.text)
    return FileSkeleton(
        path=path, language=language, accuracy=ACCURACY[language], status=result.status,
        reason=result.reason, text=result.text, source_tokens=before, skeleton_tokens=after,
        saved_percent=saved_percent(before, after) if result.status != "failed" else 0.0,
    )


def fenced(text: str, info: str = "") -> str:
    """Code block whose fence cannot be closed by the content."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{info}\n{text.rstrip()}\n{fence}\n"


def visible(name: str) -> str:
    """Escape control and bidi characters so a name cannot fake its look."""
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]",
        lambda m: f"\\u{ord(m[0]):04X}", name,
    )


def render_tree(paths: list[str]) -> str:
    """Plain directory tree for a list of file paths."""
    root: dict = {}
    for path in paths:
        node = root
        *folders, name = path.split("/")
        for folder in folders:
            node = node.setdefault(folder + "/", {})
        node.setdefault(name, None)
    lines: list[str] = []
    stack = [(root, 0, iter(sorted(root, key=lambda k: (root[k] is None, k.lower()))))]
    while stack:
        node, depth, names = stack[-1]
        name = next(names, None)
        if name is None:
            stack.pop()
            continue
        lines.append("  " * depth + visible(name))
        child = node[name]
        if child:
            order = sorted(child, key=lambda k, c=child: (c[k] is None, k.lower()))
            stack.append((child, depth + 1, iter(order)))
    return "\n".join(lines)


def project_skeleton(
    root_name: str,
    tree_paths: list[str],
    code_paths: list[str],
    read: Callable[[str], str | None],
    count: Callable[[str], int],
    docstrings: bool = False,
) -> ProjectSkeleton:
    """``tree_paths`` form the tree; ``code_paths`` are the code files among them."""
    title = visible(root_name) or "project"
    parts: list[str] = []
    included = unsupported = failed = source_tokens = size = 0
    tree = render_tree(tree_paths)
    truncated = len(tree) > MAX_MARKDOWN_CHARS // 2
    if truncated:
        tree = tree[: MAX_MARKDOWN_CHARS // 2].rsplit("\n", 1)[0] + "\n…"
    for path in code_paths:
        language = language_of(path)
        if language is None:
            unsupported += 1
            continue
        if included >= MAX_PROJECT_FILES or size + len(tree) > MAX_MARKDOWN_CHARS:
            truncated = True
            break
        source = read(path)
        if source is None:
            failed += 1
            continue
        result = file_skeleton(path, source, count, docstrings)
        if result.status == "failed":
            failed += 1
            continue
        included += 1
        source_tokens += result.source_tokens
        note = result.accuracy + (", partial" if result.status == "partial" else "")
        body = fenced(result.text, FENCE[language]) if result.text.strip() else "_Нет объявлений._\n"
        parts.append(f"## {visible(path)}\n\n_{note}_\n\n{body}")
        size += len(parts[-1])
    summary = f"Файлов: {len(tree_paths)}, со скелетом: {included}, без поддержки языка: {unsupported}."
    if failed:
        summary += f" Не разобрано: {failed}."
    if truncated:
        summary += " Результат обрезан по лимиту."
    markdown = "\n".join([f"# {title}\n", summary + "\n", fenced(tree or "(пусто)", "text"), *parts])
    after = count(markdown)
    safe = re.sub(r"[^\w.-]+", "-", root_name).strip("-.") or "project"
    return ProjectSkeleton(
        markdown=markdown, filename=f"{safe}-skeleton.md", files_included=included,
        files_unsupported=unsupported, files_failed=failed, source_tokens=source_tokens,
        skeleton_tokens=after, saved_percent=saved_percent(source_tokens, after), truncated=truncated,
    )
