"""Reads a server file that the user has chosen."""

from __future__ import annotations

from pathlib import Path

from ..errors import UserError
from . import openvpn

_MAX_BYTES = 1024 * 1024


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # Notepad's old "Unicode"
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def read(path: Path) -> dict[str, str]:
    """{text, name}. Certificates that lie next to an OpenVPN file are put into the text."""
    try:
        if path.stat().st_size > _MAX_BYTES:
            raise UserError("This file is too large for a server file.", "bad_input")
        text = _decode(path.read_bytes())
        if openvpn.looks_like(text):
            text = openvpn.inline_files(text, path.parent)
    except OSError as exc:
        raise UserError(f"The file could not be read: {exc}", "bad_input") from exc
    if "\x00" in text:
        raise UserError("This is not a server file.", "bad_input")
    return {"text": text, "name": path.stem if path.suffix.lower() in (".conf", ".ovpn") else ""}
