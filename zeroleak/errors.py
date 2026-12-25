"""Exceptions that carry a message meant for the user."""

from __future__ import annotations


class UserError(Exception):
    """A failure with a message that can be shown to the user as is."""

    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.code = code


class ConnectError(UserError):
    """The tunnel could not be established."""


class Cancelled(Exception):
    """The running operation was superseded by a newer user command."""
