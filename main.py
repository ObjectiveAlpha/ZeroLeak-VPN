"""Entry point: ``python main.py`` (add ``--restore`` to only undo all VPN changes)."""

import os
import sys


def _start() -> int:
    try:
        from zeroleak.app import main

        return main()
    except Exception:
        if "--self-check" in sys.argv:
            return 3  # another version is waiting for the answer, and a window with the error would block it
        raise


if __name__ == "__main__":
    exit_code = _start()
    # Pending UI calls run in non-daemon threads of the web view and would delay the exit.
    os._exit(exit_code)
