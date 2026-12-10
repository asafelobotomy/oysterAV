"""What networks learn about this computer: its Wi-Fi address, its name, and its IPv6 address.

NetworkManager's settings come from its config files, merged the way NetworkManager does it:
``/usr/lib/NetworkManager/conf.d``, then ``NetworkManager.conf``, then ``/run`` and ``/etc``
``conf.d`` drop-ins by file name, a later one winning (a file in ``/etc`` hides the same name in
``/usr/lib``). Per-connection settings can still override these defaults; the rows say what a new
connection gets.

``netid-on`` writes oysterAV's drop-in (the same keys Bindle's Privacy add-on writes, minus the
wired address, which breaks router reservations): random addresses while scanning, a separate
fixed Wi-Fi address per network, no computer name in DHCP, and short-lived IPv6 addresses.
``netid-off`` removes it. Both reload NetworkManager's config; each network takes the change the
next time it connects.
"""

from __future__ import annotations

import configparser
from pathlib import Path

from oyst_core.hardening import State
from oyst_core.net_check import NetCheck

DROPIN = Path("/etc/NetworkManager/conf.d/50-oysterav-privacy.conf")
HEADER = "# Written by oysterAV (Security page > Firewall > Privacy). Delete it to undo."
GROUP = "Privacy"
FIXES = ("netid-on", "netid-off")
SETTINGS = {
    ("device", "wifi.scan-rand-mac-address"): "yes",
    ("connection", "wifi.cloned-mac-address"): "stable",
    ("connection", "ipv4.dhcp-send-hostname"): "false",
    ("connection", "ipv6.dhcp-send-hostname"): "false",
    ("connection", "ipv6.ip6-privacy"): "2",
}
_HIDDEN_MAC = {"stable", "random", "stable-ssid"}


def dropin_text() -> str:
    lines = [HEADER]
    for section in ("device", "connection"):
        lines += ["", f"[{section}]"]
        lines += [f"{k}={v}" for (s, k), v in SETTINGS.items() if s == section]
    return "\n".join(lines) + "\n"


def _files(root: Path) -> list[Path]:
    """Config files in the order NetworkManager reads them."""
    by_name: dict[str, Path] = {}
    for rel in (
        "usr/lib/NetworkManager/conf.d",
        "run/NetworkManager/conf.d",
        "etc/NetworkManager/conf.d",
    ):
        folder = root / rel
        if folder.is_dir():
            for path in folder.glob("*.conf"):
                by_name[path.name] = path  # a later folder hides the same name
    main = root / "etc/NetworkManager/NetworkManager.conf"
    lib = [p for n, p in sorted(by_name.items()) if "usr/lib" in str(p)]
    rest = [p for n, p in sorted(by_name.items()) if "usr/lib" not in str(p)]
    return [*lib, *([main] if main.is_file() else []), *rest]


def nm_settings(root: Path = Path("/")) -> dict[tuple[str, str], str]:
    """(section, key) -> value for the keys oysterAV checks, after every file is read."""
    out: dict[tuple[str, str], str] = {}
    for path in _files(root):
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read_string(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, configparser.Error):
            continue
        for section, key in SETTINGS:
            # [connection] defaults may sit in any [connection*] section.
            for name in cp.sections():
                if name == section or name.startswith(section + "-"):
                    value = cp.get(name, key, fallback=None)
                    if value is not None:
                        out[(section, key)] = value.strip().lower()
    return out


def uses_networkmanager(root: Path = Path("/")) -> bool:
    return (root / "usr/bin/NetworkManager").exists() or (root / "usr/sbin/NetworkManager").exists()


def ours(root: Path = Path("/")) -> bool:
    try:
        return (root / DROPIN.relative_to("/")).read_text(encoding="utf-8").startswith(HEADER)
    except OSError:
        return False


def _tempaddr(root: Path) -> str:
    try:
        return (root / "proc/sys/net/ipv6/conf/default/use_tempaddr").read_text().strip()
    except OSError:
        return ""


def identity_checks(root: Path = Path("/")) -> list[NetCheck]:
    """Rows for the Wi-Fi address, scans, the computer's name and IPv6 addresses."""
    if not uses_networkmanager(root):
        return []
    got = nm_settings(root)
    action = "netid-off" if ours(root) else "netid-on"
    rows = []
    mac = got.get(("connection", "wifi.cloned-mac-address"), "")
    scan = got.get(("device", "wifi.scan-rand-mac-address"), "yes")
    if mac in _HIDDEN_MAC and scan in ("yes", "true", "1"):
        rows.append(
            _row(
                "netid:mac",
                "Wi-Fi address",
                "ok",
                "Each Wi-Fi network sees its own address for this computer, and scans use "
                "random ones.",
            )
        )
    else:
        why = (
            "Every Wi-Fi network sees this computer's real address"
            if mac not in _HIDDEN_MAC
            else "Wi-Fi scans show this computer's real address"
        )
        rows.append(
            _row(
                "netid:mac",
                "Wi-Fi address",
                "info",
                f"{why}, so it can be followed from network to network.",
                "Hide it: each network gets its own fixed address. Routers that reserve an "
                "address for this computer see a new one.",
            )
        )
    sends = [
        v
        for (s, k), v in got.items()
        if k.endswith("dhcp-send-hostname") and v in ("false", "no", "0")
    ]
    if len(sends) == 2:
        rows.append(
            _row(
                "netid:name",
                "Computer name on networks",
                "ok",
                "Networks you join don't learn this computer's name.",
            )
        )
    else:
        rows.append(
            _row(
                "netid:name",
                "Computer name on networks",
                "info",
                "Every network you join learns this computer's name, which often includes yours.",
                "Keep the name off: routers list this computer by its address instead.",
            )
        )
    priv = got.get(("connection", "ipv6.ip6-privacy"), "")
    if priv == "2" or (priv in ("", "-1") and _tempaddr(root) == "2"):
        rows.append(
            _row(
                "netid:ipv6",
                "IPv6 addresses",
                "ok",
                "IPv6 uses short-lived addresses, so sites can't follow this computer by its "
                "address.",
            )
        )
    else:
        rows.append(
            _row(
                "netid:ipv6",
                "IPv6 addresses",
                "info",
                "IPv6 may use one lasting address built from this computer, which sites can "
                "follow.",
                "Use short-lived IPv6 addresses.",
            )
        )
    if action == "netid-off" or any(r.state != "ok" for r in rows):
        rows[-1] = _with_action(rows[-1], action)
    return rows


def _row(cid: str, title: str, state: State, detail: str, fix: str = "") -> NetCheck:
    return NetCheck(cid, GROUP, title, state, detail, fix)


def _with_action(row: NetCheck, action: str) -> NetCheck:
    from dataclasses import replace

    return replace(row, action=action)


__all__ = [
    "DROPIN",
    "FIXES",
    "HEADER",
    "dropin_text",
    "identity_checks",
    "nm_settings",
    "ours",
    "uses_networkmanager",
]
