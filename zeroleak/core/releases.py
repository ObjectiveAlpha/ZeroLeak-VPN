"""The published versions of this app. They live on GitHub, one release for each version."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from ..constants import UPDATE_REPOSITORY
from ..errors import UserError
from ..network.fetch import fetch
from ..utils import version_key

log = logging.getLogger(__name__)

_LIST = f"https://api.github.com/repos/{UPDATE_REPOSITORY}/releases?per_page=40"
# GitHub answers 60 questions per hour and address, and many people can share the address of a VPN.
# Every release therefore carries a copy of the list, which is a normal download without that limit.
_COPY = f"https://github.com/{UPDATE_REPOSITORY}/releases/latest/download/releases.json"
_DOWNLOADS = f"https://github.com/{UPDATE_REPOSITORY}/releases/download/"

_VERSION = re.compile(r"v?(\d+\.\d+\.\d+)")
_PACKAGE = re.compile(r"[A-Za-z0-9_-]+_(\d+\.\d+\.\d+)\.zip")


@dataclass(frozen=True)
class Package:
    url: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Release:
    version: str
    date: str
    notes: list[str]
    package: Package


def parse_notes(text: str) -> list[str]:
    """The changes in the text of a release, one for each line."""
    lines = [line.strip() for line in text.splitlines()]
    return [line.lstrip("-* ").replace("`", "") for line in lines if line and not line.startswith("#")]


def _package(assets: Any, version: str) -> Package | None:
    for asset in assets if isinstance(assets, list) else []:
        match = _PACKAGE.fullmatch(str(asset.get("name") or ""))
        url, digest = str(asset.get("browser_download_url") or ""), str(asset.get("digest") or "")
        if not match or match.group(1) != version:
            continue
        if not url.startswith(_DOWNLOADS) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            log.warning("%s has no address or checksum that can be used", match.group(0))
            continue
        return Package(url, int(asset.get("size") or 0), digest.removeprefix("sha256:"))
    return None


def parse(answer: Any) -> list[Release]:
    """Finished versions with a package, newest first."""
    if not isinstance(answer, list):
        raise ValueError("GitHub sent no list of versions")
    releases = {}
    for item in answer:
        match = _VERSION.fullmatch(str(item.get("tag_name") or ""))
        if not match or item.get("draft") or item.get("prerelease"):
            continue
        version = match.group(1)
        if package := _package(item.get("assets"), version):
            notes = parse_notes(str(item.get("body") or ""))
            releases[version] = Release(version, str(item.get("published_at") or "")[:10], notes, package)
    return sorted(releases.values(), key=lambda release: version_key(release.version), reverse=True)


def load() -> list[Any]:
    """The answer of GitHub, for :func:`parse`."""
    if not UPDATE_REPOSITORY:
        raise UserError("This copy of ZeroLeak does not know where new versions are published.", "no_source")
    problem = ""
    for url in (_LIST, _COPY):
        try:
            answer = json.loads(fetch(url, timeout=12))
            parse(answer)
            return answer
        except (UserError, ValueError) as exc:
            log.warning("The list of versions could not be read from %s: %s", url, exc)
            problem = problem or str(exc)
    raise UserError(f"GitHub did not answer, so ZeroLeak does not know whether there is a new version. {problem}", "no_answer")
