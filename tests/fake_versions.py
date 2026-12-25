"""Tiny programs that behave like good and bad versions of the app. The C# compiler of Windows builds them."""

from __future__ import annotations

import io
import os
import subprocess
import zipfile
from pathlib import Path

COMPILER = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"

_SOURCE = r"""
using System; using System.IO; using System.Reflection; using System.Threading;
[assembly: AssemblyFileVersion("@VERSION@.0")]
[assembly: AssemblyDescription("@MARK@")]
static class Program {
    static int Main(string[] arguments) {
        string command = string.Join(" ", arguments);
        File.AppendAllText(@"@LOG@", "@VERSION@ " + command + "\n");
        if (command == "--self-check") return "@KIND@" == "broken" ? 3 : 0;
        if (command == "--switch") {
            if ("@KIND@" == "broken") return 1;
            using (new Mutex(false, @"@SWITCH@")) Thread.Sleep(1500);
            return 0;
        }
        switch ("@KIND@") {
            case "broken": return 7;
            case "hangs": Thread.Sleep(60000); return 0;
            case "good": new EventWaitHandle(false, EventResetMode.AutoReset, @"@WORKS@").Set(); break;
        }
        return 0;
    }
}
"""


def build(folder: Path, version: str, kind: str, *, log: Path, switch: str, works: str) -> Path:
    """``kind`` is 'good', 'broken' (stops with an error), 'hangs' (shows no window) or 'unmarked' (does not say that it knows the self-check)."""
    source, program = folder / f"{version}_{kind}.cs", folder / f"{version}_{kind}.exe"
    text = _SOURCE
    for key, value in {"VERSION": version, "KIND": kind, "MARK": "" if kind == "unmarked" else "self-check", "LOG": str(log), "SWITCH": switch, "WORKS": works}.items():
        text = text.replace(f"@{key}@", value)
    source.write_text(text, encoding="utf-8")
    subprocess.run(
        [str(COMPILER), "/nologo", "/target:winexe", f"/out:{program}", str(source)],
        check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )  # fmt: skip
    return program


def package(program: Path, **others: str) -> bytes:
    """A zip like the published ones, with a folder in it."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.write(program, "ZeroLeakVPN/ZeroLeakVPN.exe")
        for name, text in others.items():
            archive.writestr(f"ZeroLeakVPN/{name}", text)
    return data.getvalue()
