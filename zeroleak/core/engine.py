"""Run the VPN core and talk to its local control API.

The core is sing-box. For XHTTP servers a second program, Xray, carries the connection to the
server; it starts before sing-box and both count as one core.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any

from ..constants import CLASH_API_PORT
from ..errors import ConnectError
from ..paths import CORE_DIR, DATA_DIR, SINGBOX_EXE, XRAY_EXE
from ..system.shell import CREATE_NO_WINDOW, run
from .config import PROXY_TAG

log = logging.getLogger(__name__)
core_log = logging.getLogger("zeroleak.sing-box")
xray_log = logging.getLogger("zeroleak.xray")

_TERMINAL_COLORS = re.compile(r"\x1b\[[0-9;]*m")
_NOISE = ("endpoint not connected",)


def free_loopback_port(preferred: int) -> int:
    """A free TCP port on 127.0.0.1, near ``preferred`` when possible."""
    for port in (preferred, preferred + 1, preferred + 2, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return sock.getsockname()[1]
    raise ConnectError("No free local port is available.", "no_port")


# Both cores can read their configuration from the standard input. It contains the login of the
# server, so it is never written to the disk.
_FROM_INPUT = {SINGBOX_EXE.name: "stdin", XRAY_EXE.name: "stdin:"}


def _feed(proc: subprocess.Popen[bytes], data: bytes) -> None:
    assert proc.stdin is not None
    try:
        with proc.stdin:
            proc.stdin.write(data)
    except OSError as exc:
        log.warning("The core ended before it had read its configuration: %s", exc)


def launch(program: Path, config: dict[str, Any], output: int = subprocess.DEVNULL) -> subprocess.Popen[bytes]:
    """Start one of the cores."""
    proc = subprocess.Popen(
        [str(program), "run", "-c", _FROM_INPUT[program.name]],
        cwd=str(CORE_DIR),
        stdin=subprocess.PIPE,
        stdout=output,
        stderr=subprocess.STDOUT if output == subprocess.PIPE else output,
        creationflags=CREATE_NO_WINDOW,
    )
    # In a thread, because a program that a virus scanner holds back does not read yet.
    threading.Thread(target=_feed, args=(proc, json.dumps(config).encode()), name="core-config", daemon=True).start()
    return proc


def remove_old_configs() -> None:
    """Configurations contain passwords, so none may stay in the data folder."""
    for path in (DATA_DIR / "singbox_config.json", DATA_DIR / "xray_config.json", *DATA_DIR.glob("probe_*.json")):
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("%s could not be deleted: %s", path.name, exc)


def _end(proc: subprocess.Popen[bytes] | None) -> bool:
    """Returns False when the process was not running any more."""
    if proc is None or proc.poll() is not None:
        return False
    proc.terminate()
    try:
        proc.wait(3)
    except subprocess.TimeoutExpired:
        log.warning("Process %s did not stop in time and was killed", proc.pid)
        proc.kill()
        proc.wait(3)
    return True


def _check(program: Path, command: tuple[str, ...], config: dict[str, Any]) -> None:
    """Let the program read its configuration first: its message says what is wrong with the server."""
    arguments = [str(program), *command, "-c", _FROM_INPUT[program.name]]
    result = run(arguments, label=f"{program.stem} check", cwd=CORE_DIR, feed=json.dumps(config).encode())
    if not result.ok:
        detail = _TERMINAL_COLORS.sub("", result.err or result.out).splitlines()
        raise ConnectError(
            "The core rejected this server's configuration: " + (detail[-1][:300] if detail else "unknown reason"),
            "bad_config",
        )


class CoreEngine:
    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None
        self._xray: subprocess.Popen[bytes] | None = None
        self._needs_xray = False
        self.last_configs: dict[str, dict[str, Any]] = {}  # for the log export, which masks the logins
        self._recent: deque[str] = deque(maxlen=20)
        self._port = 0
        self._secret = ""
        # The control API is on loopback; a system proxy must not get in between.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # ------------------------------------------------------------------ process

    @property
    def pid(self) -> int:
        return self._proc.pid if self._proc else 0

    @property
    def running(self) -> bool:
        parts = (self._proc, self._xray) if self._needs_xray else (self._proc,)
        return all(proc is not None and proc.poll() is None for proc in parts)

    def new_api_credentials(self) -> tuple[int, str]:
        """Port and secret for the control API of the next start."""
        self._port, self._secret = free_loopback_port(CLASH_API_PORT), secrets.token_hex(16)
        return self._port, self._secret

    def start(self, config: dict[str, Any], xray_config: dict[str, Any] | None = None) -> None:
        """Validate the configuration and launch the core."""
        self.stop()
        self.last_configs = {"sing-box": config}
        _check(SINGBOX_EXE, ("check",), config)
        self._recent.clear()
        self._needs_xray = xray_config is not None
        if xray_config is not None:
            self.start_xray(xray_config)
        self._proc = launch(SINGBOX_EXE, config, subprocess.PIPE)
        threading.Thread(target=self._read_output, args=(self._proc, core_log), name="core-output", daemon=True).start()
        log.info("Core started (pid %s)", self._proc.pid)

    def start_xray(self, config: dict[str, Any]) -> None:
        """Start or replace the program that carries the connection to an XHTTP server."""
        self.last_configs["xray"] = config
        _check(XRAY_EXE, ("run", "-test"), config)
        _end(self._xray)
        self._xray = proc = launch(XRAY_EXE, config, subprocess.PIPE)
        threading.Thread(target=self._read_output, args=(proc, xray_log), name="xray-output", daemon=True).start()
        port = config["inbounds"][0]["port"]
        for _ in range(50):
            if proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                log.info("Xray started (pid %s)", proc.pid)
                return
            except OSError:
                time.sleep(0.1)
        raise ConnectError(f"The Xray core did not start. {self.last_messages()}".strip(), "core_exited")

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        carrier, self._xray, self._needs_xray = self._xray, None, False
        stopped = _end(proc)
        if _end(carrier) or stopped:
            log.info("Core stopped")

    def last_messages(self) -> str:
        return " | ".join(list(self._recent)[-3:])

    def _read_output(self, proc: subprocess.Popen[bytes], target: logging.Logger) -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = _TERMINAL_COLORS.sub("", raw.decode("utf-8", errors="replace")).strip()
            if line and not any(noise in line for noise in _NOISE):
                self._recent.append(line)
                target.info(line)
        target.debug("Output closed, exit code %s", proc.wait())

    # ------------------------------------------------------------------ control API

    def _request(self, method: str, timeout: float, path: str = "/connections") -> bytes:
        request = urllib.request.Request(
            f"http://127.0.0.1:{self._port}{path}",
            headers={"Authorization": f"Bearer {self._secret}"},
            method=method,
        )
        with self._opener.open(request, timeout=timeout) as response:
            return response.read()

    def connections(self) -> dict[str, Any]:
        """Totals and the list of open connections."""
        return json.loads(self._request("GET", 2.0).decode("utf-8"))

    def delay(self, timeout: float = 6.0) -> int:
        """Round trip through the VPN server in ms, 0 when it passes no traffic.

        The core measures this itself, so the result does not depend on Windows DNS.
        """
        query = urllib.parse.urlencode(
            {"url": "https://www.gstatic.com/generate_204", "timeout": int(timeout * 1000)}
        )
        try:
            data = json.loads(self._request("GET", timeout + 1.5, f"/proxies/{PROXY_TAG}/delay?{query}"))
            return int(data.get("delay") or 0)
        except (OSError, ValueError) as exc:
            log.debug("The server did not answer the core's check: %s", exc)
            return 0

    def close_connections(self) -> None:
        self._request("DELETE", 2.0)

    def close_connection(self, connection_id: str) -> None:
        """End one connection; the program that owns it opens a new one by itself."""
        self._request("DELETE", 2.0, f"/connections/{urllib.parse.quote(connection_id, safe='')}")
