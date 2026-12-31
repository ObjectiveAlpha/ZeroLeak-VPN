"""Questions to DNS servers, asked by this program itself instead of Windows.

Windows answers from its own memory and through whatever server it is set to. These functions ask
one certain server, so they show whether that server works. They also find the VPN servers while the
Kill Switch keeps the DNS of Windows closed.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import secrets
import socket
import ssl
import struct
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from concurrent.futures import TimeoutError as TooLate
from dataclasses import dataclass
from functools import partial

log = logging.getLogger(__name__)

A, AAAA = 1, 28
OK, NO_SUCH_NAME = 0, 3
_TRUNCATED = 0x0200
WRONG_ANSWER = "The DNS server gave a wrong answer"

HTTPS_SERVERS = ("1.1.1.1", "8.8.8.8")
TLS_SERVERS = ("9.9.9.9",)
PUBLIC_SERVERS = (*HTTPS_SERVERS, *TLS_SERVERS)

# Filters in some countries answer with this network instead of the real address.
_FALSE_ANSWERS = ipaddress.ip_network("10.10.34.0/24")


@dataclass(frozen=True)
class Answer:
    code: int  # 0: found, 3: this name does not exist
    addresses: tuple[str, ...]
    ms: int = 0

    @property
    def settled(self) -> bool:
        """The server has really looked for the name. Others refuse strangers, or are out of order."""
        return self.code in (OK, NO_SUCH_NAME)


# --------------------------------------------------------------------------- the messages (RFC 1035)


def question(name: str, kind: int = A) -> bytes:
    labels = [part.encode("idna") for part in name.rstrip(".").split(".")]
    if not all(0 < len(label) < 64 for label in labels):
        raise ValueError(f"'{name}' is not a valid name")
    coded = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return struct.pack("!6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + coded + struct.pack("!2H", kind, 1)


def _skip_name(data: bytes, position: int) -> int:
    while (length := data[position]) != 0:
        if length >= 0xC0:  # the rest of the name is somewhere else in the message
            return position + 2
        position += length + 1
    return position + 1


def read_answer(data: bytes, asked: bytes) -> tuple[int, Answer]:
    """(flags, answer). Raises ``ValueError`` when the message does not belong to the question."""
    try:
        number, flags, questions, answers = struct.unpack("!4H", data[:8])
        if number != struct.unpack("!H", asked[:2])[0] or not flags & 0x8000:
            raise ValueError(WRONG_ANSWER)
        position, found = 12, []
        for _ in range(questions):
            position = _skip_name(data, position) + 4
        for _ in range(answers):
            position = _skip_name(data, position)
            kind, _, _, size = struct.unpack("!2HIH", data[position : position + 10])
            position += 10
            if (kind, size) in ((A, 4), (AAAA, 16)):
                found.append(str(ipaddress.ip_address(data[position : position + size])))
            position += size
    except (IndexError, struct.error) as exc:
        raise ValueError(WRONG_ANSWER) from exc
    return flags, Answer(flags & 0xF, tuple(dict.fromkeys(found)))


# --------------------------------------------------------------------------- the ways to ask


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        if not (chunk := sock.recv(count - len(data))):
            raise OSError(WRONG_ANSWER)
        data += chunk
    return data


def _over_stream(sock: socket.socket, message: bytes) -> bytes:
    sock.sendall(struct.pack("!H", len(message)) + message)
    return _read_exact(sock, struct.unpack("!H", _read_exact(sock, 2))[0])


def _over_udp(server: str, message: bytes, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((server, 53))  # Windows then drops messages of others
        sock.send(message)
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            data = sock.recv(4096)
            if data[:2] == message[:2]:
                return data
    raise TimeoutError("The DNS server did not answer")


def _over_tcp(server: str, message: bytes, timeout: float) -> bytes:
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        return _over_stream(sock, message)


def _over_tls(server: str, message: bytes, timeout: float) -> bytes:
    with socket.create_connection((server, 853), timeout=timeout) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=server) as sock:
            return _over_stream(sock, message)


def _over_https(server: str, message: bytes, timeout: float) -> bytes:
    connection = http.client.HTTPSConnection(server, 443, timeout=timeout, context=ssl.create_default_context())
    try:
        kind = "application/dns-message"
        connection.request("POST", "/dns-query", message, {"Content-Type": kind, "Accept": kind})
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(WRONG_ANSWER)
        return response.read(65536)
    except http.client.HTTPException as exc:
        raise OSError(WRONG_ANSWER) from exc
    finally:
        connection.close()


_Way = Callable[[str, bytes, float], bytes]


def _ask(way: _Way, server: str, name: str, timeout: float, kind: int = A) -> Answer:
    message = question(name, kind)
    started = time.perf_counter()
    data = way(server, message, timeout)
    ms = max(1, int((time.perf_counter() - started) * 1000))
    flags, answer = read_answer(data, message)
    if way is _over_udp and flags & _TRUNCATED:
        answer = read_answer(_over_tcp(server, message, timeout), message)[1]
    return Answer(answer.code, answer.addresses, ms)


def ask(server: str, name: str, timeout: float = 2.5, kind: int = A) -> Answer:
    """Ask a server the way Windows does. Raises ``OSError`` when it stays silent."""
    try:
        return _ask(_over_udp, server, name, timeout, kind)
    except (OSError, ValueError) as exc:
        log.debug("DNS server %s over UDP: %s", server, exc)
    try:
        return _ask(_over_tcp, server, name, timeout, kind)
    except ValueError as exc:
        raise OSError(str(exc)) from exc


# --------------------------------------------------------------------------- many names, any server


def _believable(addresses: Iterable[str]) -> list[str]:
    parsed = [ipaddress.ip_address(address) for address in addresses]
    return [str(a) for a in parsed if a.version == 4 and a not in _FALSE_ANSWERS and not (a.is_loopback or a.is_unspecified)]


def find(names: list[str], own_servers: Iterable[str] = (), timeout: float = 6.0) -> dict[str, list[str]]:
    """The IPv4 addresses of ``names``. Names that nobody knows are missing.

    The first name is sent every way at once. The others follow on the ways that worked, encrypted
    ones first, because nobody on the line can read or change those.
    """
    if not names:
        return {}
    deadline = time.monotonic() + timeout
    ways = [
        *(partial(_ask, _over_https, server) for server in HTTPS_SERVERS),
        *(partial(_ask, _over_tls, server) for server in TLS_SERVERS),
        *(partial(_ask, _over_udp, server) for server in dict.fromkeys((*own_servers, *PUBLIC_SERVERS))),
    ]
    encrypted = len(HTTPS_SERVERS) + len(TLS_SERVERS)
    pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="dns")
    try:
        first = {pool.submit(way, names[0], timeout / 2): index for index, way in enumerate(ways)}
        works: dict[int, Answer] = {}
        try:
            for job in as_completed(first, timeout=timeout / 2 + 0.5):
                try:
                    if (answer := job.result()).settled:
                        works[first[job]] = answer
                except (OSError, ValueError) as exc:
                    log.debug("DNS way %s: %s", first[job], exc)
                if any(index < encrypted for index in works):
                    break  # good enough, the others would only be slower
        except TooLate:
            pass
        order = sorted(works)
        if not order:
            return {}
        log.info("Names are looked up %s", "encrypted" if order[0] < encrypted else "without encryption")

        def look_up(name: str) -> list[str]:
            for index in order[:3]:
                left = deadline - time.monotonic()
                if left < 0.2:
                    break
                try:
                    if found := _believable(ways[index](name, min(left, timeout / 2)).addresses):
                        return found
                except (OSError, ValueError) as exc:
                    log.debug("Lookup of a server failed: %s", exc)
            return []

        found = {names[0]: next((good for index in order if (good := _believable(works[index].addresses))), [])}
        jobs = {name: pool.submit(look_up, name) for name in dict.fromkeys(names[1:]) if name != names[0]}
        wait(jobs.values(), timeout=max(0.0, deadline - time.monotonic()))
        found.update({name: job.result() for name, job in jobs.items() if job.done() and not job.cancelled()})
        return {name: addresses for name, addresses in found.items() if addresses}
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
