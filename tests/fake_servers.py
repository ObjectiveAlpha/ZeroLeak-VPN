"""Small servers on this computer: websites that behave well or badly, and a SOCKS5 proxy in front of them."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable
from typing import Any

Behaviour = Callable[[socket.socket, bytes], None]


def file(size: int) -> Behaviour:
    """A healthy download."""
    return lambda sock, _: sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"x" * size)


def refuses(status: int) -> Behaviour:
    """An error page, for example after too many requests."""
    return lambda sock, _: sock.sendall(f"HTTP/1.1 {status} No\r\nConnection: close\r\n\r\nno".encode())


def cut_after(size: int) -> Behaviour:
    """A filter ends the connection after the first bytes."""
    return lambda sock, _: sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 102400\r\n\r\n" + b"x" * size)


def closes(sock: socket.socket, _: bytes) -> None:
    """The connection opens and ends without an answer."""


def silent(sock: socket.socket, _: bytes) -> None:
    time.sleep(3)


def slow(size: int, chunk: int, pause: float) -> Behaviour:
    def answer(sock: socket.socket, _: bytes) -> None:
        sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        for _part in range(0, size, chunk):
            sock.sendall(b"x" * chunk)
            time.sleep(pause)

    return answer


class Server:
    """Listens on a free port and handles every connection in its own thread."""

    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                sock, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock: socket.socket) -> None:
        with sock:
            try:
                self._handler(sock)
            except OSError:
                pass

    def close(self) -> None:
        self._listener.close()

    def __enter__(self) -> Server:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _exactly(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise OSError("closed")
        data += part
    return data


class Proxy(Server):
    """A SOCKS5 server. ``sites`` tells what the websites behind it do; unknown ones cannot be reached."""

    def __init__(self, sites: dict[str, Behaviour], login: tuple[str, str] | None = None) -> None:
        self.sites, self._login = sites, login
        self.asked: list[Any] = []  # every name that was requested
        super().__init__(self._speak)

    def _speak(self, sock: socket.socket) -> None:
        _, count = _exactly(sock, 2)
        methods = _exactly(sock, count)
        if self._login:
            if 2 not in methods:
                sock.sendall(b"\x05\xff")
                return
            sock.sendall(b"\x05\x02")
            _exactly(sock, 1)
            user = _exactly(sock, _exactly(sock, 1)[0]).decode()
            password = _exactly(sock, _exactly(sock, 1)[0]).decode()
            good = (user, password) == self._login
            sock.sendall(b"\x01\x00" if good else b"\x01\x01")
            if not good:
                return
        else:
            sock.sendall(b"\x05\x00")
        kind = _exactly(sock, 4)[3]
        name = socket.inet_ntoa(_exactly(sock, 4)) if kind == 1 else _exactly(sock, _exactly(sock, 1)[0]).decode()
        _exactly(sock, 2)
        self.asked.append(name)
        behaviour = self.sites.get(name)
        sock.sendall(b"\x05" + (b"\x00" if behaviour else b"\x04") + b"\x00\x01\x00\x00\x00\x00\x00\x00")
        if behaviour:
            request = b""
            while b"\r\n\r\n" not in request:
                part = sock.recv(4096)
                if not part:
                    return
                request += part
            behaviour(sock, request)
