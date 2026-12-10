"""Harden extras beside the sysctl file: rarely used kernel modules and kept core dumps.

Both are part of the same Harden/Undo button (``oyst-helper sysctl-harden``), so one password
and one Undo cover them. Like the sysctl file, the texts are computed here in the root-owned
install; the caller only says apply or revert.

* Modules: network protocols and buses a desktop doesn't use, each a past source of kernel
  holes (DCCP, SCTP, RDS, TIPC, ham radio, FireWire's DMA). ``install X /bin/false`` stops
  both automatic and manual loading. Thunderbolt and filesystems people still meet (UDF, HFS+)
  are left alone.
* Core dumps: systemd keeps a copy of a crashed program's memory, passwords and keys included.
  ``Storage=none`` still logs the crash and its backtrace, just not the memory.
"""

from __future__ import annotations

import re
from pathlib import Path

MODPROBE = Path("/etc/modprobe.d/90-oysterav-hardening.conf")
COREDUMP = Path("/etc/systemd/coredump.conf.d/90-oysterav-hardening.conf")
HEADER = "# Written by oysterAV (Security page > System > Harden). Undo removes it."
RARE_MODULES = (
    "dccp",
    "sctp",
    "rds",
    "tipc",
    "n-hdlc",
    "ax25",
    "netrom",
    "x25",
    "rose",
    "decnet",
    "econet",
    "af_802154",
    "ipx",
    "appletalk",
    "psnap",
    "p8023",
    "p8022",
    "can",
    "atm",
    "firewire-core",
    "firewire-ohci",
    "firewire-sbp2",
    "cramfs",
    "freevxfs",
    "jffs2",
    "vivid",
)
MODPROBE_DIRS = ("etc/modprobe.d", "run/modprobe.d", "usr/lib/modprobe.d")
COREDUMP_FILES = (
    "etc/systemd/coredump.conf",
    "usr/lib/systemd/coredump.conf.d",
    "etc/systemd/coredump.conf.d",
    "run/systemd/coredump.conf.d",
)
_BLOCK = re.compile(r"^\s*(?:install\s+(\S+)\s+/(?:usr/)?bin/(?:false|true)|blacklist\s+(\S+))")


def modprobe_text() -> str:
    lines = [HEADER] + [f"install {m} /bin/false" for m in RARE_MODULES]
    return "\n".join(lines) + "\n"


def coredump_text() -> str:
    return f"{HEADER}\n[Coredump]\nStorage=none\nProcessSizeMax=0\n"


def _conf_files(root: Path, places: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    for rel in places:
        path = root / rel
        if path.is_dir():
            files += sorted(path.glob("*.conf"))
        elif path.is_file():
            files.append(path)
    return files


def blocked_modules(root: Path = Path("/")) -> set[str]:
    out: set[str] = set()
    for path in _conf_files(root, MODPROBE_DIRS):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            m = _BLOCK.match(line)
            if m:
                out.add((m[1] or m[2]).replace("_", "-"))
    return out


def open_modules(root: Path = Path("/")) -> list[str]:
    blocked = blocked_modules(root)
    return [m for m in RARE_MODULES if m.replace("_", "-") not in blocked]


def coredump_storage(root: Path = Path("/")) -> str:
    """The Storage= that wins (later files override), default "external"."""
    storage = "external"
    for path in _conf_files(root, COREDUMP_FILES):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "Storage" and value.strip():
                storage = value.strip()
    return storage


def kept_dumps(root: Path = Path("/")) -> tuple[int, int]:
    """(how many, bytes) in /var/lib/systemd/coredump; (0, 0) when unreadable."""
    count = size = 0
    try:
        entries = list((root / "var/lib/systemd/coredump").iterdir())
    except OSError:
        return 0, 0
    for entry in entries:
        try:
            size += entry.stat().st_size
            count += 1
        except OSError:
            continue
    return count, size


__all__ = [
    "COREDUMP",
    "MODPROBE",
    "RARE_MODULES",
    "blocked_modules",
    "coredump_storage",
    "coredump_text",
    "kept_dumps",
    "modprobe_text",
    "open_modules",
]
