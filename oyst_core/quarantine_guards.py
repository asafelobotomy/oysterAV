"""Guards against quarantining scanner binaries / signature packs."""

from __future__ import annotations

from pathlib import Path

from oyst_core.packs.maldet_parse import is_maldet_self_signature_path, maldet_install_prefixes
from oyst_core.runtime.manifest import runtime_bin_dir, runtime_root

QUARANTINE_BASENAME_DENYLIST = frozenset(
    {
        "clamdscan",
        "clamscan",
        "clamd",
        "freshclam",
        "maldet",
        "rkhunter",
        "chkrootkit",
        "lynis",
        "unhide",
        "unhide-linux",
        "fangfrisch",
        "oyst-helper",
        "oyst-cli",
    }
)

_TRUSTED_BIN_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
)


def quarantine_refuse_reason(path: str) -> str | None:
    """Return a reason string if path must not be auto-quarantined, else None.

    Only real install/runtime locations are protected: a file merely *named*
    ``clamscan`` in ~/Downloads, or under some ``*/maldetect/sigs/`` elsewhere,
    is quarantined like any other detection.
    """
    expanded = Path(path).expanduser()
    try:
        resolved = expanded.resolve()
    except OSError:
        resolved = expanded
    text = str(resolved)
    for prefix in _TRUSTED_BIN_PREFIXES:
        if text.startswith(prefix) and "/" not in text[len(prefix) :]:
            return f"refusing to quarantine trusted bindir path: {text}"
    try:
        if resolved.is_relative_to(runtime_root().resolve()) or resolved.is_relative_to(
            runtime_bin_dir().resolve()
        ):
            return f"refusing to quarantine oysterAV runtime path: {text}"
    except (OSError, ValueError, RuntimeError):
        pass
    for root in maldet_install_prefixes():
        if resolved.parent == root and resolved.name in QUARANTINE_BASENAME_DENYLIST:
            return f"refusing to quarantine scanner binary: {text}"
    if is_maldet_self_signature_path(text):
        return f"refusing to quarantine maldet signature pack path: {text}"
    return None


# Where the root helper may take a file from on a user's say-so. Everything
# else (/etc, /usr, /boot, /var/lib ...) belongs to the system: an infected
# package file is fixed by reinstalling the package, never by removing it here.
_ROOT_TAKE_PREFIXES = (
    "/home/",
    "/root/",
    "/tmp/",  # nosec B108 - a path prefix check, not temp file use
    "/var/tmp/",  # nosec B108
    "/srv/",
    "/opt/",
    "/mnt/",
    "/media/",
    "/run/media/",
    "/usr/local/",
    "/var/www/",
)


def root_take_refuse_reason(path: str) -> str | None:
    """Why root must not quarantine ``path`` for a user, or None when it may."""
    import os

    if not path.startswith("/") or os.path.realpath(path) != path:
        return "give the file's real absolute path (no links)"
    if not any(path.startswith(prefix) for prefix in _ROOT_TAKE_PREFIXES):
        return (
            f"{path} is a system file: oysterAV will not remove it. "
            "If a package's file is infected, reinstall the package."
        )
    return quarantine_refuse_reason(path)
