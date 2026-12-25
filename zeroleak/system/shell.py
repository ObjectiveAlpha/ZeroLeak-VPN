"""Hidden execution of Windows commands and PowerShell scripts, with full logging."""

from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
_POWERSHELL = _SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"

# CreateProcess accepts about 32k characters; longer scripts go through a temporary file.
_MAX_ENCODED_LENGTH = 30000

_PRELUDE = (
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false);\n"
)

_STEP_MARK = "@@step "

# Collects one error per step instead of stopping, and reports them as JSON at the end.
# The preference is set globally because the network and firewall cmdlets live in modules,
# and module functions do not see a preference that is local to the calling function.
_STEP_HELPERS = r"""
$script:stepErrors = @()
function Step([string]$name, [scriptblock]$body) {
    $global:ErrorActionPreference = 'Stop'
    [Console]::Out.WriteLine("@@step $name")
    try { $null = & $body }
    catch { $script:stepErrors += "${name}: $($_.Exception.Message)" }
    finally { $global:ErrorActionPreference = 'Continue' }
}
"""


@dataclass(frozen=True)
class CommandResult:
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


def system32(name: str) -> str:
    """Absolute path of a system tool, so a planted file in PATH is never executed."""
    return str(_SYSTEM32 / name)


def run(
    args: list[str], *, label: str, timeout: float = 30.0, cwd: Path | None = None, feed: bytes | None = None
) -> CommandResult:
    """Run a program without a console window. Failures are returned, never raised.

    ``feed`` is what the program reads from its standard input.
    """
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            **({"stdin": subprocess.DEVNULL} if feed is None else {"input": feed}),
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            creationflags=CREATE_NO_WINDOW,
        )
        result = CommandResult(
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace").strip(),
            proc.stderr.decode("utf-8", errors="replace").strip(),
        )
    except subprocess.TimeoutExpired:
        result = CommandResult(-1, "", f"timed out after {timeout:.0f}s")
    except OSError as exc:
        result = CommandResult(-1, "", str(exc))

    elapsed = time.perf_counter() - started
    level = logging.DEBUG if result.ok else logging.WARNING
    log.log(level, "CMD %s -> code=%s in %.2fs", label, result.code, elapsed)
    if result.err:
        log.log(level, "CMD %s stderr: %s", label, result.err[:2000])
    return result


def _run_streaming(args: list[str], *, label: str, timeout: float, on_line: Callable[[str], None]) -> CommandResult:
    """Like :func:`run`, but reports every output line while the program is still working."""
    started = time.perf_counter()
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except OSError as exc:
        log.warning("CMD %s could not start: %s", label, exc)
        return CommandResult(-1, "", str(exc))
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    lines = []
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").strip()
            lines.append(line)
            on_line(line)
        code = proc.wait()
    finally:
        timer.cancel()
    log.log(logging.WARNING if code else logging.DEBUG, "CMD %s -> code=%s in %.2fs", label, code, time.perf_counter() - started)
    return CommandResult(code, "\n".join(lines), "")


def powershell(
    script: str, *, label: str, timeout: float = 60.0, on_line: Callable[[str], None] | None = None
) -> CommandResult:
    """Run a script in Windows PowerShell 5.1."""
    full_script = _PRELUDE + script
    base = [
        str(_POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive",
        "-OutputFormat", "Text", "-ExecutionPolicy", "Bypass",
    ]  # fmt: skip
    encoded = base64.b64encode(full_script.encode("utf-16-le")).decode("ascii")

    def execute(arguments: list[str]) -> CommandResult:
        if on_line:
            return _run_streaming([*base, *arguments], label=f"PS:{label}", timeout=timeout, on_line=on_line)
        return run([*base, *arguments], label=f"PS:{label}", timeout=timeout)

    if len(encoded) <= _MAX_ENCODED_LENGTH:
        return execute(["-EncodedCommand", encoded])

    handle, name = tempfile.mkstemp(suffix=".ps1", prefix="zeroleak_")
    try:
        with os.fdopen(handle, "w", encoding="utf-8-sig") as stream:
            stream.write(full_script)
        return execute(["-File", name])
    finally:
        Path(name).unlink(missing_ok=True)


def powershell_json(
    script: str, *, label: str, timeout: float = 60.0, on_line: Callable[[str], None] | None = None
) -> Any | None:
    """Run a script that prints one JSON document; ``None`` when it failed."""
    result = powershell(script, label=label, timeout=timeout, on_line=on_line)
    result = CommandResult(
        result.code, "\n".join(line for line in result.out.splitlines() if not line.startswith(_STEP_MARK)), result.err
    )
    start = min((i for i in (result.out.find("{"), result.out.find("[")) if i >= 0), default=-1)
    if start < 0:
        log.warning("PS:%s returned no JSON (code=%s): %s", label, result.code, result.out[:500])
        return None
    try:
        return json.loads(result.out[start:])
    except ValueError as exc:
        log.warning("PS:%s returned invalid JSON (%s): %s", label, exc, result.out[:500])
        return None


def powershell_steps(
    script: str, *, label: str, timeout: float = 90.0, on_step: Callable[[str], None] | None = None
) -> list[str]:
    """Run a script made of ``Step`` blocks and return the messages of the failed ones.

    ``on_step`` is called with the name of each step at the moment it starts.
    """

    def on_line(line: str) -> None:
        if on_step and line.startswith(_STEP_MARK):
            on_step(line.removeprefix(_STEP_MARK))

    full = _STEP_HELPERS + script + "\nConvertTo-Json -Compress -InputObject @{ errors = @($script:stepErrors) }"
    data = powershell_json(full, label=label, timeout=timeout, on_line=on_line if on_step else None)
    if not isinstance(data, dict):
        return [f"{label}: Windows PowerShell did not complete the operation"]
    errors = data.get("errors") or []
    errors = [str(item) for item in (errors if isinstance(errors, list) else [errors])]
    for message in errors:
        log.warning("PS:%s step failed: %s", label, message)
    return errors


def quote(value: str) -> str:
    """Quote a string literal for PowerShell, which also treats curly quotes as quotes."""
    text = str(value)
    for mark in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        text = text.replace(mark, mark * 2)
    return f"'{text}'"


def quote_list(values: list[str]) -> str:
    return "@(" + ",".join(quote(value) for value in values) + ")"
