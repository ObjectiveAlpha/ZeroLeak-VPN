"""Live packet capture on the tunnel or the active network adapter."""

from __future__ import annotations

import logging
import socket
import threading
from collections import deque
from collections.abc import Callable
from itertools import islice
from typing import Any

import psutil

from ..constants import TUN_IPV4, TUN_NAME
from ..errors import UserError
from . import packets
from .packets import Packet

log = logging.getLogger(__name__)

MAX_PACKETS = 2000
MAX_ROWS = 400


class PacketCapture:
    """Captures with a raw socket; stays completely idle until it is started."""

    def __init__(self, host_of: Callable[[str], str]) -> None:
        self._host_of = host_of
        self._packets: deque[Packet] = deque(maxlen=MAX_PACKETS)
        self._lock = threading.Lock()
        self._socket: socket.socket | None = None
        self._stop = threading.Event()
        self._ports: dict[tuple[str, int], str] = {}
        self._next_id = 1
        self._interface = ""

    @property
    def running(self) -> bool:
        return self._socket is not None

    def status(self) -> dict[str, Any]:
        return {"running": self.running, "interface": self._interface, "count": len(self._packets)}

    # ------------------------------------------------------------------ control

    def start(self, through_tunnel: bool) -> None:
        if self.running:
            return
        address, self._interface = (TUN_IPV4, TUN_NAME) if through_tunnel else self._local_address()
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            sock.bind((address, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(0.5)
        except OSError as exc:
            sock.close()
            raise UserError(f"Capture could not start on {self._interface}: {exc}", "capture") from exc
        self._stop = threading.Event()
        self._socket = sock
        threading.Thread(target=self._capture_loop, args=(sock, address, self._stop), name="capture", daemon=True).start()
        threading.Thread(target=self._port_loop, args=(self._stop,), name="capture-ports", daemon=True).start()
        log.info("Packet capture started on %s (%s)", self._interface, address)

    def stop(self) -> None:
        sock, self._socket = self._socket, None
        self._stop.set()
        if sock is None:
            return
        try:
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        except OSError:
            log.debug("Adapter was already gone when capture stopped")
        sock.close()
        log.info("Packet capture stopped (%s packets)", len(self._packets))

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()

    # ------------------------------------------------------------------ reading

    def rows(self, search: str, show_control: bool) -> list[dict[str, Any]]:
        """Newest matching packets, newest first."""
        needle = search.strip().lower()
        with self._lock:
            snapshot = list(self._packets)

        def matches(packet: Packet) -> bool:
            if packet.is_control and not show_control:
                return False
            fields = (packet.address, packet.remote_ip, packet.process, packet.protocol, packet.summary, packet.text)
            return not needle or any(needle in field.lower() for field in fields)

        return [
            {
                "id": p.id,
                "time": p.time,
                "outbound": p.outbound,
                "process": p.process,
                "protocol": p.protocol,
                "address": p.address,
                "summary": p.summary[:160],
                "size": len(p.payload),
            }
            for p in islice((p for p in reversed(snapshot) if matches(p)), MAX_ROWS)
        ]

    def detail(self, packet_id: int) -> dict[str, Any]:
        with self._lock:
            packet = next((p for p in self._packets if p.id == packet_id), None)
        if packet is None:
            raise UserError("This packet is no longer in the buffer.", "not_found")
        return {
            "id": packet.id,
            "time": packet.time,
            "outbound": packet.outbound,
            "process": packet.process,
            "protocol": packet.protocol,
            "address": packet.address,
            "remote_ip": packet.remote_ip,
            "size": len(packet.payload),
            "text": packet.text[:4000],
            "hex": packets.hex_dump(packet.payload),
        }

    # ------------------------------------------------------------------ workers

    @staticmethod
    def _local_address() -> tuple[str, str]:
        """Address of the adapter that has the default route. No packet is sent."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(("192.0.2.1", 80))
                address = sock.getsockname()[0]
            except OSError as exc:
                raise UserError("There is no active network adapter to capture on.", "capture") from exc
        for name, addresses in psutil.net_if_addrs().items():
            if any(item.address == address for item in addresses):
                return address, name
        return address, "Network adapter"

    def _capture_loop(self, sock: socket.socket, address: str, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                raw = sock.recvfrom(65535)[0]
            except TimeoutError:
                continue
            except OSError as exc:
                if not stop.is_set():
                    log.warning("Packet capture ended: %s", exc)
                    self._socket = None
                break
            packet = packets.parse(raw, address, self._next_id)
            if packet is None:
                continue
            self._next_id += 1
            packet.process = self._ports.get((packet.transport, packet.local_port), "System")
            packet.host = packet.host or self._host_of(packet.remote_ip)
            with self._lock:
                self._packets.append(packet)

    def _port_loop(self, stop: threading.Event) -> None:
        """Keep the port-to-process table fresh without slowing down the capture."""
        names: dict[int, str] = {}
        while not stop.is_set():
            table: dict[tuple[str, int], str] = {}
            try:
                for conn in psutil.net_connections("inet"):
                    if not conn.pid or not conn.laddr:
                        continue
                    if conn.pid not in names:
                        try:
                            names[conn.pid] = psutil.Process(conn.pid).name()
                        except psutil.Error:
                            continue
                    table[("TCP" if conn.type == socket.SOCK_STREAM else "UDP", conn.laddr.port)] = names[conn.pid]
                self._ports = table
            except (psutil.Error, OSError) as exc:
                log.debug("Could not read the port table: %s", exc)
            if len(names) > 2000:
                names.clear()
            stop.wait(2.0)
