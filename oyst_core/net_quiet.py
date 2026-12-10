"""Whether this computer announces itself on the local network, and whether its clock is
authenticated.

**Announcing** (mDNS through Avahi or systemd-resolved, LLMNR): on a café or hotel network,
everyone nearby sees the computer's name and services, and a machine that answers an LLMNR or
mDNS lookup can pose as another one. ``announce-off`` writes
``/etc/systemd/resolved.conf.d/91-oysterav-quiet.conf`` (MulticastDNS=no, LLMNR=no) and stops
Avahi; the file records whether Avahi was on, so ``announce-on`` puts back what was there.
Printers and shares found by name stop showing up until it's undone.

**Time** (check only): NTP answers aren't signed, so someone on the network path can move the
clock, which breaks certificate checks and log times. chrony with NTS servers is authenticated;
Bindle's "NTS time" module sets that up.
"""

from __future__ import annotations

import re
from pathlib import Path

from oyst_core.net_check import NetCheck

DROPIN = Path("/etc/systemd/resolved.conf.d/91-oysterav-quiet.conf")
HEADER = "# Written by oysterAV (Security page > Firewall > Privacy). Delete it to undo."
AVAHI_UNITS = ("avahi-daemon.socket", "avahi-daemon.service")
FIXES = ("announce-off", "announce-on")
GROUP = "Privacy"


def dropin_text(*, avahi_was_on: bool) -> str:
    was = "on" if avahi_was_on else "off"
    return f"{HEADER}\n# avahi: {was}\n[Resolve]\nMulticastDNS=no\nLLMNR=no\n"


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def quiet_on(root: Path = Path("/")) -> bool:
    return _read(root / DROPIN.relative_to("/")).startswith(HEADER)


def avahi_was_on(text: str) -> bool:
    return "# avahi: on" in text


def unit_running(unit: str, root: Path = Path("/")) -> bool:
    folder = root / "run/systemd/units"
    try:
        return any(p.name == f"invocation:{unit}" for p in folder.iterdir())
    except OSError:
        return False


def announce_check(resolvectl: str | None, root: Path = Path("/")) -> list[NetCheck]:
    if quiet_on(root):
        return [
            NetCheck(
                "announce",
                GROUP,
                "Announcing on the network",
                "ok",
                "This computer doesn't announce its name or answer name lookups from the "
                "network. Printers found by name won't show up until you undo it.",
                action="announce-on",
            )
        ]
    who = []
    if unit_running("avahi-daemon.service", root):
        who.append("Avahi")
    if "+mDNS" in (resolvectl or ""):
        who.append("systemd-resolved (mDNS)")
    if not who:
        return []
    return [
        NetCheck(
            "announce",
            GROUP,
            "Announcing on the network",
            "info",
            f"{' and '.join(who)} tell everyone on the local network this computer's name and "
            "services. Fine at home; on public Wi-Fi it helps others find and follow you.",
            "Stop announcing. Printers and shares found by name stop showing up until you undo it.",
            action="announce-off",
        )
    ]


_NTS = re.compile(r"^\s*(server|pool)\s+\S+.*\bnts\b", re.MULTILINE)


def time_check(root: Path = Path("/")) -> list[NetCheck]:
    conf = _read(root / "etc/chrony.conf")
    chrony = unit_running("chronyd.service", root)
    if chrony and _NTS.search(conf):
        return [
            NetCheck(
                "time:nts",
                GROUP,
                "Clock",
                "ok",
                "The clock is set from NTS servers, so its time can't be faked on the way.",
            )
        ]
    if chrony or unit_running("systemd-timesyncd.service", root):
        tool = "chrony" if chrony else "systemd-timesyncd"
        return [
            NetCheck(
                "time:nts",
                GROUP,
                "Clock",
                "info",
                f"{tool} sets the clock over plain NTP, which anyone on the network path can "
                "fake: a wrong clock breaks certificate checks and log times.",
                'Bindle\'s "NTS time" module (Privacy add-on) switches to authenticated NTS '
                "servers.",
            )
        ]
    return []


__all__ = [
    "AVAHI_UNITS",
    "DROPIN",
    "FIXES",
    "HEADER",
    "announce_check",
    "avahi_was_on",
    "dropin_text",
    "quiet_on",
    "time_check",
    "unit_running",
]
