"""oyst-helper net-fix for the privacy fixes (runs as root): private DNS, browser WebRTC policy,
protecting NetworkManager VPNs, and the VPN kill switch.

The caller names only the fix. Files, keys and commands come from this root-owned install, every
file is marked as oysterAV's, and undo removes only files that carry the mark.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from collections.abc import Callable
from fnmatch import fnmatch
from pathlib import Path

from oyst_core import killswitch as ks
from oyst_core import private_dns as pdns
from oyst_core import vpn_protect as vp
from oyst_core import webrtc_policy as wr
from oyst_core.privileged.helper_privacy_more import FIXES as MORE_FIXES
from oyst_core.privileged.safe_write import write_text_nofollow

Result = tuple[str, int, str]
Runner = Callable[[list[str]], tuple[int, str]]
FIXES = pdns.FIXES + wr.FIXES + vp.FIXES + ks.FIXES + MORE_FIXES
NOTE = -1  # a Result's code for "done, and the person should know this": printed as ``note:``


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _remove_ours(path: Path, mark: str) -> bool:
    if path.is_symlink() or not path.is_file() or mark not in _read(path)[:400]:
        return False
    path.unlink()
    return True


def _dns(fix: str, run: Runner) -> list[Result]:
    if fix == "dns-network":
        removed = _remove_ours(pdns.DROPIN, pdns.HEADER)
        out: list[Result] = [("Remove oysterAV's DNS settings", 0, "" if removed else "none")]
    else:
        provider = fix.removeprefix("dns-")
        write_text_nofollow(pdns.DROPIN, pdns.dropin_text(provider), mode=0o644)
        out = [(f"Use {pdns.PROVIDERS[provider][0]}, encrypted; LLMNR off", 0, "")]
    rc, msg = run(["systemctl", "restart", "systemd-resolved"])
    return [*out, ("Restart systemd-resolved", rc, msg)]


def _webrtc(fix: str) -> list[Result]:
    on = fix == "webrtc-on"
    out: list[Result] = []
    ff = wr.FIREFOX_POLICIES
    if on or ff.is_file():
        try:
            text = wr.firefox_merge(_read(ff), on=on)
            write_text_nofollow(ff, text, mode=0o644, preserve_mode=True)
            out.append(("Firefox policy", 0, ""))
        except (OSError, ValueError) as exc:
            out.append(("Firefox policy", 2, str(exc)))
    for folder in wr.CHROMIUM_DIRS:
        path = folder / wr.CHROMIUM_FILE
        if on and folder.parent.parent.is_dir():  # the browser's /etc folder exists
            write_text_nofollow(path, wr.chromium_text(), mode=0o644)
            out.append((f"Policy in {folder}", 0, ""))
        elif not on and path.is_file() and not path.is_symlink():
            path.unlink()
            out.append((f"Removed {path}", 0, ""))
    return out


def _vpn(fix: str, run: Runner) -> list[Result]:
    rc, text = run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])
    if rc != 0:
        return [("Read NetworkManager's VPNs", rc, text)]
    conns = vp.parse_connections(text)
    if not conns:
        return [("No VPN profiles in NetworkManager", 0, "")]
    routes_ok = vp.route_table_honoured(vp.nm_version(run(["nmcli", "--version"])[1]))
    steps = vp.protect_steps(conns, routes_ok=routes_ok, on=fix == "vpn-protect")
    out: list[Result] = []
    for label, argv in steps:
        if not argv:  # nothing to run: the profile takes it at its next connection
            out.append((label, NOTE, ""))
            continue
        rc, text = run(argv)
        if rc != 0 and vp.is_reapply(argv):
            name = label.removeprefix("Apply it to ").removesuffix(" now")
            out.append((vp.later_note(name), NOTE, ""))
        else:
            out.append((label, rc, text))
    return out


def _endpoints(run: Runner) -> tuple[list[str], list[str]]:
    """VPN servers: WireGuard peers, NetworkManager profiles' servers, and host routes around a VPN
    (OpenVPN and NetworkManager route their server through the normal connection)."""
    texts = [run(["wg", "show", "all", "endpoints"])[1]]
    rc, listing = run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])
    for conn in vp.parse_connections(listing if rc == 0 else ""):
        rc, detail = run(["nmcli", "-t", "connection", "show", conn["uuid"]])
        if rc == 0:
            texts.extend(
                line
                for line in detail.splitlines()
                if "endpoint" in line or "remote" in line or "gateway" in line
            )
    texts.append(_host_routes(run(["ip", "-4", "route", "show", "table", "all"])[1]))
    return ks.endpoints_from_text("\n".join(texts))


def _host_routes(text: str) -> str:
    """Single-address routes through a non-VPN interface, outside the local network."""
    out = []
    for line in text.splitlines():
        words = line.split()
        if not words or "/" in words[0] or words[0] in ("local", "broadcast", "default"):
            continue
        dev = words[words.index("dev") + 1] if "dev" in words[:-1] else ""
        if dev and not any(fnmatch(dev, pat) for pat in ks.VPN_IFACES) and _public(words[0]):
            out.append(words[0])
    return " ".join(out)


def _public(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def _resolve_hosts(text: str) -> str:
    """VPN servers given by host name, resolved now (while lookups still work)."""
    found: list[str] = []
    for host in set(re.findall(r"(?:remote|gateway)\s*=\s*([A-Za-z0-9.-]+)", text)):
        try:
            found.extend(str(info[4][0]) for info in socket.getaddrinfo(host, None)[:8])
        except OSError:
            continue
    return " ".join(found)


def _killswitch(fix: str, run: Runner) -> list[Result]:
    if fix == "killswitch-off":
        out: list[Result] = [
            ("Stop the kill switch", *run(["systemctl", "disable", "--now", ks.UNIT.name]))
        ]
        run(["nft", "delete", "table", "inet", ks.TABLE])
        for path in (ks.UNIT, ks.DISPATCHER, ks.RULESET):
            if ks.written_by_us(path) and not path.is_symlink():
                path.unlink()
        run(["systemctl", "daemon-reload"])
        return [*out, ("Remove its files", 0, "")]
    if fix == "killswitch-refresh" and not ks.is_on():
        return []
    v4, v6 = _endpoints(run)
    if fix == "killswitch-on":
        extra4, extra6 = ks.endpoints_from_text(_resolve_hosts(_nm_details(run)))
        v4 += [a for a in extra4 if a not in v4]
        v6 += [a for a in extra6 if a not in v6]
    old4, old6 = ks.endpoints_from_text(_server_lines(_read(ks.RULESET)))
    v4 += [a for a in old4 if a not in v4]
    v6 += [a for a in old6 if a not in v6]
    if fix == "killswitch-on" and not v4 and not v6:
        return [("Find your VPN servers", 2, "none found: connect your VPN first, then try again")]
    write_text_nofollow(ks.RULESET, ks.ruleset_text(v4[:64], v6[:64]), mode=0o644)
    out = [
        (f"Allow {len(v4) + len(v6)} VPN server address(es)", *run(["nft", "-f", str(ks.RULESET)]))
    ]
    if fix == "killswitch-on":
        write_text_nofollow(ks.UNIT, ks.unit_text(), mode=0o644)
        write_text_nofollow(ks.DISPATCHER, ks.dispatcher_text(), mode=0o755)
        run(["systemctl", "daemon-reload"])
        out.append(("Load it at every boot", *run(["systemctl", "enable", ks.UNIT.name])))
    return out


def _nm_details(run: Runner) -> str:
    rc, listing = run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])
    texts = []
    for conn in vp.parse_connections(listing if rc == 0 else ""):
        texts.append(run(["nmcli", "-t", "-g", "vpn.data", "connection", "show", conn["uuid"]])[1])
    return "\n".join(t.replace(",", "\n") for t in texts)


def _server_lines(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if "elements" in line).replace("{", " ")


def run_privacy_fix(fix: str, run: Runner) -> list[Result]:
    if fix in pdns.FIXES:
        return _dns(fix, run)
    if fix in wr.FIXES:
        return _webrtc(fix)
    if fix in vp.FIXES:
        return _vpn(fix, run)
    if fix in ks.FIXES:
        os.umask(0o022)
        return _killswitch(fix, run)
    if fix in MORE_FIXES:
        from oyst_core.privileged.helper_privacy_more import run_more_fix

        os.umask(0o022)
        return run_more_fix(fix, run)
    return [("Unknown fix", 2, fix)]


__all__ = ["FIXES", "NOTE", "run_privacy_fix"]
