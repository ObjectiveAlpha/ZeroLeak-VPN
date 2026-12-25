"""Check on a real Windows that the filters of the Kill Switch do what they promise.

    python tools/test_killswitch.py            (needs administrator rights)

The computer keeps working during the test, even with a VPN connected: every filter only
applies to three copies of a small test program. The result is printed and written to
``killswitch_result.json`` in the folder given with ``--out``.
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import tests  # noqa: E402, F401  (keeps all data paths away from the real ones)
from zeroleak.system import firewall, wfp  # noqa: E402

REFUSED = 10013
OUTSIDE = ("192.0.2.1", 443)  # reserved for documentation, so no real computer is contacted
STUN = "162.159.207.0"  # stun.cloudflare.com

# Runs in a copy of python.exe. Prints the error number of Windows, 0 when it worked.
# Windows drops refused UDP packets without an error, so only an answer proves that one got through.
PROBE = r"""
import socket, sys
kind, local, host, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
question = {
    "dns": bytes.fromhex("123401000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01",
    "stun": bytes.fromhex("000100002112a442") + b"zeroleaktest",
}.get(kind)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if question else socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    if local:
        s.bind((local, 0))
    s.connect((host, port))
    if question:
        s.send(question)
        s.recv(512)
    print(0)
except TimeoutError:
    print(10060)
except OSError as exc:
    print(getattr(exc, "winerror", None) or -1)
"""

Probe = tuple[Path, str, tuple[str, int], str]


def copy_program(folder: Path, name: str) -> Path:
    """A second python.exe: for Windows it is another program."""
    target = folder / name
    target.mkdir()
    base = Path(sys.base_prefix)
    shutil.copy2(base / "python.exe", target / f"{name}.exe")
    for library in [*base.glob("python3*.dll"), *base.glob("vcruntime*.dll")]:
        shutil.copy2(library, target)
    return target / f"{name}.exe"


def probe(program: Path, kind: str, target: tuple[str, int], local: str) -> int:
    result = subprocess.run(
        [str(program), "-S", "-c", PROBE, kind, local, target[0], str(target[1])],
        capture_output=True, text=True, timeout=20, env={"PYTHONHOME": sys.base_prefix, "SystemRoot": r"C:\Windows"},
        creationflags=subprocess.CREATE_NO_WINDOW,
    )  # fmt: skip
    if result.returncode or not result.stdout.strip():
        raise SystemExit(f"The test program does not run: {result.stderr[-400:]}")
    return int(result.stdout)


def probes(*wanted: Probe) -> list[int]:
    """Several probes at the same time."""
    with ThreadPoolExecutor(max_workers=len(wanted)) as pool:
        return list(pool.map(lambda item: probe(*item), wanted))


def network() -> tuple[str, str]:
    """(address of this computer in the home network, router), read from ipconfig."""
    text = subprocess.run(["ipconfig.exe"], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW).stdout.decode("mbcs", "replace")
    for block in re.split(r"\r?\n(?=\S)", text):
        found = re.findall(r"(\d+\.\d+\.\d+\.\d+)", block)
        if len(found) >= 3 and re.match(r"(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))", found[0]) and not found[0].startswith("172.19.64."):
            return found[0], found[-1]
    raise SystemExit("No adapter with a private address and a router was found. Connect to your network first.")


def only_for(programs: list[Path], filters: dict[int, wfp.Filter]) -> dict[int, wfp.Filter]:
    """Limit every filter to the test programs, so nothing else on the computer is touched."""
    limits = tuple(wfp.program(str(path)) for path in programs)
    return {
        slot: item if any(c.field == "program" for c in item.conditions) else dataclasses.replace(item, conditions=(*item.conditions, *limits))
        for slot, item in filters.items()
    }


class Report:
    def __init__(self) -> None:
        self.rows: list[dict[str, object]] = []

    def check(self, title: str, passed: bool | None, detail: object = "") -> None:
        word = {True: "OK     ", False: "FAILED ", None: "skipped"}[passed]
        self.rows.append({"title": title, "passed": passed, "detail": str(detail)})
        print(f"[{word}] {title}  {detail}", flush=True)


def run(report: Report, folder: Path) -> None:
    core, browser, app = (copy_program(folder, name) for name in ("zl_core", "zl_browser", "zl_app"))
    local, router = network()
    has_tunnel = bool(wfp.interface_luid(firewall.TUN_NAME))
    server = socket.create_server(("127.0.0.1", 0))
    threading.Thread(target=lambda: [server.accept() for _ in range(9)], daemon=True).start()
    programs = [core, browser, app]

    def plan(**changes: object) -> dict[int, wfp.Filter]:
        with mock.patch.object(firewall, "_own_exe", return_value=str(app)):
            placed = firewall.build_filters(firewall.LockPlan(cores=(str(core),), server_ips=(OUTSIDE[0],), **changes))
        if has_tunnel:
            placed |= firewall._tunnel_filters()
        return only_for(programs, placed)

    page = (browser, "tcp", (router, 80), local)
    router_dns = (browser, "dns", (router, 53), local)
    stun = (browser, "stun", (STUN, 3478), local)
    outside, router_page, router_names, stun_answer = probes((browser, "tcp", OUTSIDE, local), page, router_dns, stun)
    free = outside != REFUSED
    report.check("State before the test", True, f"outside {outside}, router {router_page}, names {router_names}, STUN {stun_answer}, tunnel {has_tunnel}")

    with wfp.Engine(dynamic=True) as engine:
        engine.replace(wfp.SLOTS, plan())
        report.check("Windows accepts every filter", engine.existing() == set(plan()), f"{len(plan())} filters")
        left, core_home, core_out, app_server, app_other, home, names, tcp53, tcp853, own = probes(
            (browser, "tcp", OUTSIDE, local),
            (core, "tcp", (router, 80), local),
            (core, "tcp", OUTSIDE, local),
            (app, "tcp", OUTSIDE, local),
            (app, "tcp", ("192.0.2.2", 443), local),
            page,
            router_dns,
            (browser, "tcp", (router, 53), local),
            (browser, "tcp", (router, 853), local),
            (browser, "tcp", ("127.0.0.1", server.getsockname()[1]), ""),
        )
        report.check("A program cannot leave outside the tunnel", left == REFUSED, left)
        report.check("The core gets out, also past the Windows Firewall", REFUSED not in (core_home, core_out), (core_home, core_out))
        report.check("This app may test a server", app_server != REFUSED if free else None, app_server)
        report.check("This app reaches nothing but the servers", app_other == REFUSED, app_other)
        report.check("The home network stays open", home != REFUSED if router_page != REFUSED else None, home)
        report.check("No names to the router", {tcp53, tcp853} == {REFUSED}, (tcp53, tcp853))
        report.check("No names to the router, UDP", names != 0 if router_names == 0 else None, names)
        report.check("Programs on this computer reach each other", own == 0, own)
        if has_tunnel:
            page_in, names_in = probes((browser, "tcp", ("1.1.1.1", 443), ""), (browser, "dns", ("1.1.1.1", 53), ""))
            report.check("Programs use the tunnel", page_in == 0, page_in)
            report.check("DNS works inside the tunnel", names_in == 0, names_in)
        else:
            report.check("Programs use the tunnel", None, "no tunnel is connected")

        engine.replace(wfp.SLOTS, plan(home_network=False))
        code = probe(*page)
        report.check("The strict lock closes the home network", code == REFUSED, code)

        engine.replace(wfp.SLOTS, plan(everything=False))
        left, answer = probes((browser, "tcp", OUTSIDE, local), stun)
        report.check("Without the Kill Switch programs may leave", left != REFUSED if free else None, left)
        report.check("WebRTC address search stays closed", answer != 0 if stun_answer == 0 else None, answer)

        engine.clear()
        report.check("Nothing is left after unlocking", not engine.existing())
    code = probe(browser, "tcp", OUTSIDE, local)
    report.check("The computer is as before", (code == REFUSED) == (not free), code)

    persistent(report, plan(), browser, local)


def persistent(report: Report, filters: dict[int, wfp.Filter], browser: Path, local: str) -> None:
    """The real keys, still limited to the test programs: the lock has to survive the end of the app."""
    if wfp.is_locked():
        report.check("The lock survives a crash of the app", None, "the real Kill Switch of the app is on")
        return
    try:
        with wfp.Engine() as engine:
            engine.replace(wfp.SLOTS, filters, persistent=True)
        code = probe(browser, "tcp", OUTSIDE, local)
        report.check("The lock survives a crash of the app", wfp.is_locked() and code == REFUSED, code)

        script = (ROOT / "tools" / "emergency_restore.ps1").read_text(encoding="utf-8")
        part = re.search(r"(?s)try \{\s+Add-Type.*?\n\}\ncatch \{.*?\n\}", script)
        assert part is not None
        rescue = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", part.group(0)],
            capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW,
        )  # fmt: skip
        report.check("The rescue script removes the lock", not wfp.is_locked(), (rescue.stdout + rescue.stderr).strip()[-300:])
    finally:
        problems = firewall.unlock()
        with wfp.Engine() as engine:
            report.check("Everything is cleaned up", not problems and not engine.existing(), problems or "")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()), help="folder for the result")
    options = parser.parse_args()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("Please start this test as administrator.")
        return 2
    report = Report()
    try:
        with tempfile.TemporaryDirectory(prefix="zeroleak_test_", ignore_cleanup_errors=True) as folder:
            run(report, Path(folder))
    except (Exception, SystemExit) as exc:
        report.check("The test ran to its end", False, f"{type(exc).__name__}: {exc}")
    failed = [row for row in report.rows if row["passed"] is False]
    (options.out / "killswitch_result.json").write_text(json.dumps(report.rows, indent=2), encoding="utf-8")
    print(f"\n{len(report.rows)} checks, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
