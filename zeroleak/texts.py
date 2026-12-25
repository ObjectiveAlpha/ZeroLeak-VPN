"""Translates texts that appear outside of the page: the menu next to the clock and message boxes of Windows.

The dictionaries are those of the page, ui/web/js/ru.js and fa.js, and this is a port of ui/web/js/i18n.js: English
text is the key, and "{a}" in a key stands for anything.
"""

from __future__ import annotations

import functools
import json
import re

from .paths import WEB_DIR

_STRING = r'"((?:[^"\\]|\\.)*)"'
_HOLE = r"\{(\w+)\}"

LANGUAGES = ("en", "ru", "fa")  # the first one is that of the texts themselves
_SEMICOLONS = {"fa": "؛ "}


class Dictionary:
    def __init__(self, source: str, semicolon: str) -> None:
        self._semicolon = semicolon
        pairs = re.findall(rf"{_STRING}\s*:\s*{_STRING}", source)
        self.entries: dict[str, str] = {json.loads(f'"{key}"'): json.loads(f'"{value}"') for key, value in pairs}
        self._templates = []
        for key, value in self.entries.items():
            if names := re.findall(_HOLE, key):
                texts = re.split(r"\{\w+\}", key)
                weight = sum(map(len, texts))
                # "{a} of {b}" would fit half of all English sentences, so such patterns take single words only.
                anything = r"(\S+)" if key.startswith("{") and weight < 6 else r"([\s\S]+?)"
                self._templates.append((weight, re.compile(anything.join(map(re.escape, texts))), names, value))
        self._templates.sort(key=lambda template: -template[0])  # the most specific one wins

    def translate(self, text: str) -> str | None:
        """The translation, or ``None`` when the dictionary has nothing that fits."""
        text = text.strip()
        if text in self.entries:
            return self.entries[text]
        for _, pattern, names, value in self._templates:
            if found := pattern.fullmatch(text):
                values = {name: self.translate(part) or part for name, part in zip(names, found.groups(), strict=True)}
                return re.sub(_HOLE, lambda hole: values[hole.group(1)], value)
        return self._translate_parts(text)

    def _translate_parts(self, text: str) -> str | None:
        """Several texts in one: lines, a list, or "name: message"."""
        for mark, own in (("\n", "\n"), ("; ", self._semicolon)):
            parts = text.split(mark)
            if len(parts) > 1 and any(known := [self.translate(part) for part in parts]):
                return own.join(new or old for new, old in zip(known, parts, strict=True))
        name, mark, message = text.partition(": ")
        if mark and ":" not in name and (own := self.translate(name)):
            return f"{own}: {self.translate(message) or message}"
        return None


@functools.cache
def dictionary(language: str) -> Dictionary:
    try:
        source = (WEB_DIR / "js" / f"{language}.js").read_text(encoding="utf-8")
    except OSError:  # a damaged installation still has to say what is wrong
        source = ""
    return Dictionary(source, _SEMICOLONS.get(language, "; "))


def native(language: str, text: str, **values: object) -> str:
    """The text in the language of the app."""
    english = text.format(**values) if values else text
    return english if language == LANGUAGES[0] else dictionary(language).translate(english) or english
