"""Icon next to the Windows clock, with the connection state as its colour."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from ..constants import APP_NAME

log = logging.getLogger(__name__)

_QUERY_END_SESSION = 0x11

_COLORS = {
    "connected": (62, 207, 154),
    "connecting": (242, 176, 78),
    "disconnecting": (242, 176, 78),
    "locked": (240, 97, 109),
    "disconnected": (143, 161, 165),
}

_PHASES = {
    "connected": "Protected",
    "connecting": "Connecting",
    "disconnecting": "Disconnecting",
    "locked": "Internet blocked by the Kill Switch",
    "disconnected": "Not protected",
}


def _draw(phase: str) -> Any:
    """The app's symbol in the colour of the connection state."""
    from .brand import draw

    return draw(64, _COLORS.get(phase, _COLORS["disconnected"]))


@contextmanager
def announcement(message: str) -> Iterator[Callable[[], None]]:
    """Show a message near the clock while no window is there. The given function takes it away."""
    icon = None

    def show(shown: Any) -> None:
        shown.visible = True
        shown.notify(message[:250], APP_NAME)

    def close() -> None:
        nonlocal icon
        gone, icon = icon, None
        if gone is not None:
            gone.stop()

    try:
        import pystray

        icon = pystray.Icon("ZeroLeak", _draw("connecting"), APP_NAME)
        icon.run_detached(show)
    except Exception:
        log.exception("The message near the clock is not available")
    try:
        yield close
    finally:
        close()


def _allow_shutdown(icon: Any) -> None:
    """The window behind the icon answers 0 to everything it does not know. To Windows that means: do not shut down."""
    getattr(icon, "_message_handlers", {})[_QUERY_END_SESSION] = lambda *_: 1


class Tray:
    def __init__(
        self,
        *,
        text: Callable[..., str],
        phase: Callable[[], str],
        dns: Callable[[], str],
        dns_mode: Callable[[], bool],
        on_dns: Callable[[], None],
        previous: Callable[[], str],
        on_open: Callable[[], None],
        on_connect: Callable[[bool], None],
        on_disconnect: Callable[[], None],
        on_previous: Callable[[], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._text = text
        self._phase = phase
        self._dns = dns  # the name of the DNS that the user has chosen, or an empty text
        self._dns_mode = dns_mode
        self._on_dns = on_dns
        self._previous = previous  # the version that "go back" leads to, or an empty text
        self._on_open = on_open
        self._on_connect = on_connect
        self._on_disconnect = on_disconnect
        self._on_previous = on_previous
        self._on_exit = on_exit
        self._icon: Any = None

    @property
    def running(self) -> bool:
        return self._icon is not None

    def start(self) -> None:
        """Show the icon. The app also works without it, so failures are only logged."""
        try:
            import pystray

            item = pystray.MenuItem

            def idle(_: Any) -> bool:
                return self._phase() == "locked" or (self._phase() == "disconnected" and not self._dns_mode())

            menu = pystray.Menu(
                item(lambda _: self._text("Open ZeroLeak"), lambda: self._on_open(), default=True),
                pystray.Menu.SEPARATOR,
                item(
                    lambda _: self._text("Reconnect" if self._phase() == "locked" else "Connect"),
                    lambda: self._on_connect(False),
                    visible=idle,
                ),
                item(lambda _: self._text("Connect to the best server"), lambda: self._on_connect(True), visible=idle),
                item(
                    lambda _: self._text("Disconnect"),
                    lambda: self._on_disconnect(),
                    visible=lambda _: self._phase() in ("connected", "connecting"),
                ),
                item(lambda _: self._text("Restore my former DNS"), lambda: self._on_dns(), visible=lambda _: bool(self._dns())),
                item(
                    lambda _: self._text("Use my last DNS again"),
                    lambda: self._on_dns(),
                    visible=lambda _: self._dns_mode() and not self._dns() and self._phase() == "disconnected",
                ),
                pystray.Menu.SEPARATOR,
                item(
                    lambda _: self._text("Go back to version {version}", version=self._previous()),
                    lambda: self._on_previous(),
                    visible=lambda _: bool(self._previous()),
                ),
                item(lambda _: self._text("Exit"), lambda: self._on_exit()),
            )
            icon = pystray.Icon("ZeroLeak", _draw(self._phase()), APP_NAME, menu)
            _allow_shutdown(icon)
            icon.run_detached()
            self._icon = icon
            self.refresh()
        except Exception:
            log.exception("The tray icon is not available")

    def refresh(self) -> None:
        """Match colour, tooltip and menu to the current state and language."""
        if self._icon is None:
            return
        try:
            phase = self._phase()
            dns = self._dns() if phase == "disconnected" else ""
            self._icon.icon = _draw("connected" if dns else phase)
            state = f"DNS {dns}" if dns else self._text("DNS changer" if self._dns_mode() and phase == "disconnected" else _PHASES[phase])
            self._icon.title = f"{APP_NAME}: {state}"[:120]
            self._icon.update_menu()
        except Exception:
            log.exception("The tray icon could not be updated")

    def notify(self, message: str) -> None:
        if self._icon is not None:
            try:
                self._icon.notify(message[:250], APP_NAME)
            except Exception:
                log.exception("The notification could not be shown")

    def notify_hidden(self) -> None:
        self.notify(self._text("ZeroLeak keeps running here. Right-click the icon to exit."))

    def stop(self) -> None:
        icon, self._icon = self._icon, None
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                log.debug("The tray icon was already gone", exc_info=True)
