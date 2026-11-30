"""ClamAV security-patch advisory (non-blocking; the hard floor is ClamAVPack.min_version)."""

from __future__ import annotations

import re

from oyst_core.privileged.runner import run_command, version_gte

# ClamAV 1.5.0 keys clamd's clean-file cache on SHA2-256 (MD5 before), so a cached "clean"
# can no longer be borrowed by a colliding file and turning the cache off only costs speed.
CACHE_SAFE_SINCE = "1.5.0"


def host_clamav_version() -> str | None:
    """Version of the distribution's ClamAV (the one clamd runs), or None."""
    from oyst_core.runtime.resolver import system_tool_path

    for tool in ("clamdscan", "clamscan"):
        path = system_tool_path(tool)
        if not path:
            continue
        try:
            res = run_command([path, "--version"], timeout=30)
        except (ValueError, OSError):
            continue
        match = re.search(r"ClamAV\s+([\d.]+)", res.stdout or "")
        if match:
            return match.group(1)
    return None


def cache_is_safe(version: str | None = None) -> bool:
    """True when clamd's result cache needs no DisableCache (ClamAV 1.5.0 or newer)."""
    found = version if version is not None else host_clamav_version()
    return version_gte(found, CACHE_SAFE_SINCE)


# Oldest patch release per supported line with current security fixes
# (1.5.5 / 1.4.7, 2026-11-18: ten parser flaws, CVE-2026-76411 to CVE-2026-76516).
RECOMMENDED_PATCH: dict[tuple[int, int], str] = {(1, 4): "1.4.7", (1, 5): "1.5.5"}


def security_advisory(version: str | None) -> str | None:
    """Plain-language update advice when a supported line lacks security fixes."""
    if not version:
        return None
    match = re.match(r"(\d+)\.(\d+)", version)
    if not match:
        return None
    recommended = RECOMMENDED_PATCH.get((int(match.group(1)), int(match.group(2))))
    if recommended and not version_gte(version, recommended):
        return (
            f"ClamAV {version} is missing security fixes; update to {recommended} or newer "
            "as soon as your distribution offers it."
        )
    return None
