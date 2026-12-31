"""Reachability, latency, throughput and exit-address measurements."""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any

import psutil

from ..constants import SPEED_PROBE_PORT, TUN_NAME
from ..core import xray
from ..core.config import build_probe_config, prepare_outbound
from ..core.engine import free_loopback_port, launch
from ..core.links import ProxyLink, link_of
from ..core.tactics import IKEV2, LOGIN_TYPES, STANDARD, Tactic
from ..paths import SINGBOX_EXE, XRAY_EXE
from ..system import ikev2, uplink
from . import download

log = logging.getLogger(__name__)

_USER_AGENT = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
_PING_HOSTS = ("cp.cloudflare.com", "www.gstatic.com")
_PING_PATH = "/generate_204"
_PING_URLS = tuple(f"http://{host}{_PING_PATH}" for host in _PING_HOSTS)

# Measurements must reflect the tunnel itself, not a proxy configured in Windows.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str, timeout: float, limit: int = 2_000_000) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers=_USER_AGENT)
    with _opener.open(request, timeout=timeout) as response:
        return response.status, response.read(limit)


def http_date(url: str, timeout: float) -> str:
    """The server's clock, from the Date header."""
    request = urllib.request.Request(url, headers=_USER_AGENT, method="HEAD")
    with _opener.open(request, timeout=timeout) as response:
        return response.headers.get("Date") or ""


def _elapsed_ms(started: float) -> int:
    return max(1, int((time.perf_counter() - started) * 1000))


# --------------------------------------------------------------------------- names


class Resolver:
    """Resolves server names and remembers them.

    Once the Kill Switch is on, the DNS of Windows only works through the tunnel. While the tunnel
    is down, ``ask_alone`` finds the servers: it lets this app out to a few DNS servers and nobody else.
    """

    _FRESH = 60.0  # seconds; within one attempt nothing is asked twice

    def __init__(self) -> None:
        self.offline = False  # set while the kill switch is on and the tunnel is down
        self.ask_alone: Callable[[list[str]], dict[str, list[str]]] = lambda _: {}
        self._cache: dict[str, list[str]] = {}
        self._asked: dict[str, float] = {}
        self._lock = threading.Lock()
        self._asking = threading.Lock()

    def resolve(self, host: str) -> list[str]:
        try:
            socket.inet_aton(host)
            if host.count(".") == 3:
                return [host]
        except OSError:
            pass
        if self.offline:
            self._renew([host])
            if cached := self.cached(host):
                return cached
            raise OSError(f"The address of {host} could not be found.")
        try:
            addresses = list(dict.fromkeys(socket.gethostbyname_ex(host)[2]))
        except (OSError, UnicodeError) as exc:
            cached = self.cached(host)
            if cached:
                log.info("Using the remembered address of the server (DNS error: %s)", exc)
                return cached
            raise OSError(f"The address of {host} could not be found.") from exc
        self._keep({host: addresses})
        return addresses

    def _keep(self, addresses: dict[str, list[str]]) -> None:
        with self._lock:
            self._cache.update(addresses)
            self._asked.update(dict.fromkeys(addresses, time.monotonic()))

    def _renew(self, hosts: list[str]) -> None:
        """Look up names past the Kill Switch. The remembered addresses stay for names that are not found."""
        with self._asking:  # another thread may be looking for the same names
            limit = time.monotonic() - self._FRESH
            with self._lock:
                old = [host for host in hosts if host not in self._cache or self._asked.get(host, limit) <= limit]
            if old:
                self._keep(self.ask_alone(old))

    def cached(self, host: str) -> list[str]:
        with self._lock:
            return list(self._cache.get(host, []))

    def known(self, host: str) -> list[str]:
        """Addresses available without a DNS query."""
        try:
            socket.inet_aton(host)
            return [host]
        except OSError:
            return self.cached(host)

    def remembered(self) -> dict[str, list[str]]:
        with self._lock:
            return dict(self._cache)

    def remember(self, addresses: dict[str, list[str]]) -> None:
        """Addresses that an earlier run of the app has looked up."""
        with self._lock:
            self._cache = {**addresses, **self._cache}

    def warm(self, hosts: list[str], timeout: float) -> None:
        """Look up many servers at once, usually before the firewall is locked."""
        names = [host for host in dict.fromkeys(hosts) if self.known(host) != [host]]
        if self.offline:
            self._renew(names)
            return
        pending = [host for host in names if not self.known(host)]
        if not pending:
            return
        pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="resolve")
        futures = [pool.submit(self._resolve_quietly, host) for host in pending]
        done, _ = wait(futures, timeout=timeout)
        pool.shutdown(wait=False, cancel_futures=True)
        log.debug("Looked up %s of %s backup servers", len(done), len(pending))

    def _resolve_quietly(self, host: str) -> None:
        try:
            self.resolve(host)
        except OSError:
            pass


resolver = Resolver()


def first_address(host: str) -> str:
    return resolver.resolve(host)[0]


def local_listener_exe(port: int) -> str | None:
    """Executable that listens on a local TCP port, e.g. another proxy app."""
    try:
        for conn in psutil.net_connections("tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr.port == port and conn.pid:
                return psutil.Process(conn.pid).exe() or None
    except (psutil.Error, OSError) as exc:
        log.warning("Could not identify the process on port %s: %s", port, exc)
    return None


# --------------------------------------------------------------------------- SOCKS5


class SocksError(OSError):
    """The SOCKS5 server refused or broke the protocol."""


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise SocksError("The SOCKS5 server closed the connection.")
        data += chunk
    return data


def _around_tunnel(address: str) -> tuple[str, int] | None:
    """Local address that leads to a server past a running tunnel. None: no tunnel is in the way.

    Without it, Windows would send the test of a server through the server in use, and the
    result would describe the way between the two.
    """
    if TUN_NAME not in psutil.net_if_stats() or not ipaddress.ip_address(address).is_global:
        return None
    adapter = uplink.find()
    return (adapter.address, 0) if adapter else None


@contextmanager
def socks5_connect(
    proxy: tuple[str, int],
    username: str,
    password: str,
    target: tuple[str, int],
    timeout: float,
    source: tuple[str, int] | None = None,
) -> Iterator[socket.socket]:
    """Open a TCP connection to ``target`` through a SOCKS5 proxy (RFC 1928 / 1929)."""
    with socket.create_connection(proxy, timeout=timeout, source_address=source) as sock:
        sock.sendall(b"\x05\x02\x00\x02" if username or password else b"\x05\x01\x00")
        version, method = _read_exact(sock, 2)
        if version != 5:
            raise SocksError("The server is not a SOCKS5 proxy.")
        if method == 0x02:
            user, secret = username.encode()[:255], password.encode()[:255]
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
            if _read_exact(sock, 2)[1] != 0:
                raise SocksError("The SOCKS5 user name or password is wrong.")
        elif method != 0x00:
            raise SocksError("The SOCKS5 server requires a login method that is not supported.")

        try:
            destination = b"\x01" + socket.inet_aton(target[0])
        except OSError:
            name = target[0].encode("idna")
            destination = b"\x03" + bytes([len(name)]) + name
        sock.sendall(b"\x05\x01\x00" + destination + target[1].to_bytes(2, "big"))
        _, reply, _, address_type = _read_exact(sock, 4)
        if reply != 0:
            raise SocksError("The SOCKS5 server could not reach the internet.")
        length = {1: 4, 4: 16}.get(address_type)
        _read_exact(sock, (length if length is not None else _read_exact(sock, 1)[0]) + 2)
        yield sock


def verify_socks5(host: str, port: int, username: str, password: str, timeout: float = 6.0) -> None:
    """Raise ``OSError`` unless the proxy accepts the login and relays traffic."""
    with socks5_connect((host, port), username, password, ("1.1.1.1", 80), timeout, _around_tunnel(host)):
        pass


# --------------------------------------------------------------------------- servers


def server_latency(entry: dict[str, Any], timeout: float = 4.0) -> int:
    """Answer time in milliseconds; 0 when the server is unreachable."""
    try:
        link = link_of(entry)
        address = first_address(link.server)
        if link.outbound["type"] == IKEV2:
            source = _around_tunnel(address)
            return ikev2.ping(address, timeout, source, link.port)
        if link.uses_udp:
            return _latency_over_udp(link, address, timeout)
        if link.protocol == "SOCKS5":
            username, password = link.outbound.get("username", ""), link.outbound.get("password", "")
            started = time.perf_counter()
            verify_socks5(address, link.port, username, password, timeout)
        else:
            source = _around_tunnel(address)
            started = time.perf_counter()
            socket.create_connection((address, link.port), timeout=timeout, source_address=source).close()
        return _elapsed_ms(started)
    except (OSError, ValueError) as exc:
        log.debug("Latency test of '%s' failed: %s", entry.get("name"), exc)
        return 0


_NEWEST = (99, 0)  # these servers get the same configuration for every core
_udp_tests = threading.BoundedSemaphore(6)  # each of them needs a process of its own


def _latency_over_udp(link: ProxyLink, address: str, timeout: float) -> int:
    """These servers stay silent when somebody only knocks, so a small request goes through them."""
    outbound = prepare_outbound(link.outbound, version=_NEWEST, tactic=STANDARD, server_ip=address)
    with _udp_tests, temporary_core(outbound) as port:
        first = proxy_delay(port, timeout)  # contains the handshake with the server
        return min(first, proxy_delay(port, timeout) or first) if first else 0


def _through(port: int, timeout: float) -> download.Opener:
    return lambda host: socks5_connect(("127.0.0.1", port), "", "", (host, 80), timeout)


def server_speed(
    entry: dict[str, Any], *, version: tuple[int, int], tactic: Tactic, timeout: float = 12.0
) -> dict[str, Any]:
    """Download 100 KB through one server without touching the system network settings."""
    try:
        link = link_of(entry)
        address = first_address(link.server)
        if link.protocol == "SOCKS5":
            proxy, source = (address, link.port), _around_tunnel(address)
            username, password = link.outbound.get("username", ""), link.outbound.get("password", "")
            return download.measure(
                lambda host: socks5_connect(proxy, username, password, (host, 80), timeout, source), timeout=timeout
            )
        outbound = prepare_outbound(link.outbound, version=version, server_ip=address, tactic=tactic)
        with temporary_core(outbound) as port:
            return download.measure(_through(port, timeout), timeout=timeout)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}


def outbound_works(outbound: dict[str, Any], timeout: float = 8.0) -> int:
    """Send 30 KB through a prepared outbound. Milliseconds, or 0 when it fails.

    Some filters let a connection open and cut it after a few packets, so a short answer proves nothing.
    """
    try:
        with temporary_core(outbound) as port:
            result = download.measure(_through(port, timeout), 30_000, timeout)
        return result["elapsed_ms"] if result["ok"] else 0
    except (OSError, ValueError) as exc:
        log.debug("Outbound check failed: %s", exc)
        return 0


def http_via(port: int, host: str, path: str, timeout: float, *, secure: bool = False) -> tuple[int, bytes]:
    """HTTP request through a local SOCKS5 port. Returns (status, body)."""
    with socks5_connect(("127.0.0.1", port), "", "", (host, 443 if secure else 80), timeout) as raw:
        encrypted = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if secure else nullcontext(raw)
        with encrypted as sock:
            sock.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while len(data) < 64_000 and (chunk := sock.recv(8192)):
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    parts = head.split(None, 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise OSError("no valid answer")
    return int(parts[1]), body


def proxy_delay(port: int, timeout: float = 5.0) -> int:
    """Round trip through a local SOCKS5 port in ms, 0 when nothing comes back."""
    deadline = time.perf_counter() + timeout
    for host in _PING_HOSTS:  # servers behind Cloudflare cannot reach the first one
        started = time.perf_counter()
        if deadline - started < 0.5:
            break
        try:
            http_via(port, host, _PING_PATH, deadline - started)
            return _elapsed_ms(started)
        except OSError as exc:
            log.debug("Server delay test with %s failed: %s", host, exc)
    return 0


def exit_through(outbound: dict[str, Any], timeout: float = 7.0) -> dict[str, Any]:
    """Where a server's traffic comes out, found out before Windows uses the server. Empty when unknown."""
    try:
        with temporary_core(outbound) as port:
            for url, convert in _EXIT_SERVICES[:2]:
                scheme, _, rest = url.partition("://")
                host, _, path = rest.partition("/")
                try:
                    _, body = http_via(port, host, "/" + path, timeout, secure=scheme == "https")
                    if info := convert(json.loads(body.decode("utf-8"))):
                        return info
                except (OSError, ValueError) as exc:
                    log.info("%s did not tell the exit of the server: %s", host, exc)
    except (OSError, ValueError) as exc:
        log.info("The exit of the server could not be checked in advance: %s", exc)
    return {}


LOGIN_PATIENCE = 15.0  # seconds
_port_lock = threading.Lock()


def _test_core(outbound: dict[str, Any], port: int) -> tuple[Path, dict[str, Any]]:
    """The program that understands this server, and its configuration."""
    if xray.needed_for(outbound):
        adapter = uplink.find()
        return XRAY_EXE, xray.build_config(outbound, port=port, adapter=adapter.name if adapter else "", resolve=first_address)
    return SINGBOX_EXE, build_probe_config(outbound, port)


@contextmanager
def temporary_core(
    outbound: dict[str, Any], on_start: Callable[[subprocess.Popen[bytes]], None] | None = None
) -> Iterator[int]:
    """A second, loopback-only core that forwards through ``outbound``.

    ``on_start`` receives the process, so that a test can be stopped at once.
    """
    if outbound["type"] == IKEV2 and "interface" not in outbound:  # Windows has to connect first
        login = (outbound["server"], outbound["address"], outbound["username"], outbound["password"])
        with ikev2.test_connection(*login) as adapter, temporary_core({**outbound, "interface": adapter}, on_start) as port:
            yield port
        return
    proc: subprocess.Popen[bytes] | None = None
    try:
        with _port_lock:  # keep parallel tests from choosing the same port
            port = free_loopback_port(SPEED_PROBE_PORT)
            program, config = _test_core(outbound, port)
            if not program.exists():
                raise OSError("The core is not installed")
            proc = launch(program, config)
            if on_start:
                on_start(proc)
            _wait_for_port(proc, port)
        if outbound["type"] in LOGIN_TYPES:
            _wait_for_login(proc, port)
        yield port
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(2)
            except subprocess.TimeoutExpired:
                proc.kill()


def _wait_for_login(proc: subprocess.Popen[bytes], port: int) -> None:
    """These servers need some seconds to log in, and the core refuses every connection before that."""
    deadline = time.monotonic() + LOGIN_PATIENCE
    while (left := deadline - time.monotonic()) > 0 and proc.poll() is None:
        if proxy_delay(port, min(left, 4.0)):
            return
        time.sleep(0.25)
    raise OSError("The server did not accept the login")


def _wait_for_port(proc: subprocess.Popen[bytes], port: int) -> None:
    for _ in range(40):
        if proc.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise OSError("The test core did not start")


# --------------------------------------------------------------------------- active tunnel


def tunnel_alive(timeout: float = 5.0) -> bool:
    """A real round trip through the tunnel.

    Opening a TCP connection is not enough: the virtual adapter answers it locally, even
    when the VPN server is gone.
    """
    for url in _PING_URLS:
        try:
            if http_get(url, timeout)[0] in (200, 204):
                return True
        except OSError as exc:
            log.debug("Tunnel probe %s failed: %s", url, exc)
    try:
        context = ssl.create_default_context()
        with socket.create_connection(("1.1.1.1", 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname="one.one.one.one"):
                return True
    except OSError as exc:
        log.debug("Tunnel TLS probe failed: %s", exc)
        return False


def tunnel_ping(on_note: Callable[[str], None] = lambda _: None) -> dict[str, Any]:
    """Average round trip of three small web requests through the tunnel."""
    samples = []
    for number, url in enumerate((*_PING_URLS, _PING_URLS[0]), 1):
        on_note(f"Request {number} of 3" + (f", last {samples[-1]} ms" if samples else ""))
        started = time.perf_counter()
        try:
            http_get(url, 5.0)
            samples.append(_elapsed_ms(started))
        except OSError as exc:
            log.debug("Tunnel ping failed: %s", exc)
    if not samples:
        return {"ok": False, "error": "No answer through the tunnel"}
    return {"ok": True, "avg_ms": sum(samples) // len(samples), "min_ms": min(samples), "max_ms": max(samples)}


def tunnel_speed() -> dict[str, Any]:
    """Download 100 KB through the active tunnel."""
    return download.measure(lambda host: socket.create_connection((host, 80), timeout=10.0), timeout=15.0)


# --------------------------------------------------------------------------- exit address


def _from_ip_api(data: dict[str, Any]) -> dict[str, Any] | None:
    if data.get("status") != "success" or not data.get("query"):
        return None
    return {
        "ip": data["query"],
        "country": data.get("country", ""),
        "country_code": data.get("countryCode", ""),
        "city": data.get("city", ""),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "isp": data.get("isp") or data.get("org") or "",
        "timezone": data.get("timezone", ""),
    }


def _from_ipwhois(data: dict[str, Any]) -> dict[str, Any] | None:
    if not data.get("success", True) or not data.get("ip"):
        return None
    network, zone = data.get("connection") or {}, data.get("timezone") or {}
    return {
        "ip": data["ip"],
        "country": data.get("country", ""),
        "country_code": data.get("country_code", ""),
        "city": data.get("city", ""),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "isp": network.get("isp") or network.get("org") or "",
        "timezone": zone.get("id", ""),
    }


def _from_ipify(data: dict[str, Any]) -> dict[str, Any] | None:
    if not data.get("ip"):
        return None
    return {"ip": data["ip"], "country": "", "country_code": "", "city": "", "isp": "", "timezone": ""}


_EXIT_SERVICES = (
    ("http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,isp,org,timezone,query", _from_ip_api),
    ("https://ipwho.is/", _from_ipwhois),
    ("https://api.ipify.org?format=json", _from_ipify),
)


def locate_address(address: str, timeout: float = 5.0) -> dict[str, Any]:
    """Country of a public address. Empty when unknown."""
    try:
        _, body = http_get(f"http://ip-api.com/json/{address}?fields=status,country,countryCode,query", timeout)
        return _from_ip_api(json.loads(body.decode("utf-8"))) or {}
    except (OSError, ValueError) as exc:
        log.debug("Address lookup failed: %s", exc)
        return {}


def exit_details(timeout: float = 6.0) -> dict[str, Any]:
    """Public IP address and its location, as seen by the internet."""
    error = "No lookup service answered"
    for url, convert in _EXIT_SERVICES:
        started = time.perf_counter()
        try:
            _, body = http_get(url, timeout)
            info = convert(json.loads(body.decode("utf-8")))
        except (OSError, ValueError) as exc:
            error = str(exc)
            log.debug("Exit lookup failed: %s", exc)
            continue
        if info:
            return {"ok": True, "latency_ms": _elapsed_ms(started), **info}
    return {"ok": False, "error": error}
