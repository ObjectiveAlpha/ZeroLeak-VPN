"""Finds the texts that people see, in the Python code and in the web interface."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "zeroleak"
SCRIPTS = PACKAGE / "ui" / "web" / "js"

_ESCAPES = {"n": "\n", "t": "\t"}
HOLE = "§"  # stands for a value that is only known while the app runs


def _plain(text: str) -> str:
    """The value of a JavaScript string."""

    def replace(match: re.Match[str]) -> str:
        code = match.group(1)
        return chr(int(code[1:], 16)) if code[0] == "u" and len(code) == 5 else _ESCAPES.get(code, code)

    return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", replace, text, flags=re.DOTALL)


# --------------------------------------------------------------------------- Python


def _text_of(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(str(part.value) if isinstance(part, ast.Constant) else HOLE for part in node.values)
    return None


def _skipped(tree: ast.Module) -> set[int]:
    """Nodes whose texts nobody sees in the interface: descriptions of the code and the log."""
    skipped: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef) and ast.get_docstring(node) is not None:
            skipped.add(id(node.body[0].value))
        is_log = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and "log" in ast.unparse(node.func.value).lower()
        if is_log or isinstance(node, ast.Assert | ast.Raise) and "RuntimeError" in ast.unparse(node):
            skipped.update(id(child) for child in ast.walk(node))
        if isinstance(node, ast.JoinedStr):
            skipped.update(id(part) for part in node.values)
    return skipped


def in_python() -> Iterator[tuple[str, int, str]]:
    """(file, line, text) of everything that looks like a sentence or a title."""
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skipped = _skipped(tree)
        for node in ast.walk(tree):
            text = _text_of(node)
            if text and id(node) not in skipped:
                yield str(path.relative_to(PACKAGE)), node.lineno, text


# --------------------------------------------------------------------------- JavaScript


def _scan(source: str) -> Iterator[tuple[int, str]]:
    """(position, text) of every string in a script; values inside `...${}...` become holes."""
    index = 0
    while index < len(source):
        two, char = source[index : index + 2], source[index]
        if two == "//":
            index = source.find("\n", index)
            if index < 0:
                return
        elif two == "/*":
            index = source.index("*/", index) + 2
        elif char in "\"'":
            end = re.compile(rf"(?:[^{char}\\\n]|\\.)*").match(source, index + 1).end()
            yield index, _plain(source[index + 1 : end])
            index = end + 1
        elif char == "`":
            start, index, text = index, index + 1, ""
            while source[index] != "`":
                if source.startswith("${", index):
                    begin, depth, index = index + 2, 1, index + 2
                    while depth:
                        if source[index] == "`":  # a template inside a template
                            index = source.index("`", index + 1)
                        depth += {"{": 1, "}": -1}.get(source[index], 0)
                        index += 1
                    for position, inner in _scan(source[begin : index - 1]):
                        yield begin + position, inner
                    text += HOLE
                    continue
                if source[index] == "\\":
                    index += 1
                text += source[index]
                index += 1
            yield start, _plain(text)
            index += 1
        else:
            index += 1


def in_scripts(*skip: str) -> Iterator[tuple[str, int, str]]:
    for path in sorted(SCRIPTS.glob("*.js")):
        if path.name not in skip:
            source = path.read_text(encoding="utf-8")
            for position, text in _scan(source):
                yield path.name, source.count("\n", 0, position) + 1, text
