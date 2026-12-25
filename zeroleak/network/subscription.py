"""Download subscription feeds and turn them into server entries."""

from __future__ import annotations

import logging
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from ..core.links import extract_links, new_server_entry
from ..errors import UserError

log = logging.getLogger(__name__)

_MAX_BYTES = 10 * 1024 * 1024
_HEADERS = {"User-Agent": "v2rayN/6.45"}


def _is_certificate_error(exc: Exception) -> bool:
    reason = getattr(exc, "reason", exc)
    return isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError)


def fetch(url: str, *, allow_invalid_certificate: bool = False, timeout: float = 20.0) -> list[dict[str, Any]]:
    """Return the servers of a subscription.

    Self-hosted panels often use a self-signed certificate. That is only accepted after the
    user has explicitly allowed it, because anyone on the network could replace the list.
    """
    if not url.lower().startswith(("http://", "https://")):
        raise UserError("A subscription address starts with http:// or https://", "bad_url")
    log.info("Fetching subscription from %s", urlsplit(url).hostname)
    context = ssl.create_default_context()
    if allow_invalid_certificate:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        log.warning("Certificate check is off for this subscription (allowed by the user)")
    try:
        request = urllib.request.Request(url, headers=_HEADERS)
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            text = response.read(_MAX_BYTES).decode("utf-8", errors="replace").strip()
    except (OSError, ValueError) as exc:
        if _is_certificate_error(exc):
            raise UserError(
                "This subscription server has no valid certificate, so its identity cannot be confirmed.",
                "invalid_certificate",
            ) from exc
        detail = f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else str(getattr(exc, "reason", exc))
        raise UserError(f"The subscription could not be downloaded ({detail}).", "download_failed") from exc

    links, error = extract_links(text)
    if not links:
        raise UserError(error or "The subscription contains no supported servers.", "empty")
    return [new_server_entry(uri, link, source=url) for uri, link in links]
