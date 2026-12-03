"""The Firewall tab's check-up: is the firewall set up the safe way for a desktop?

Reads only what ``firewall overview`` already gathered plus UFW's world-readable files, so it
adds no password prompt and no root command. The fixes are ``hardening set fw-defaults`` and
``hardening set ssh-limit`` (``oyst_core.net_fix``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core.hardening import State
from oyst_core.net_check import NetCheck

GROUP = "Firewall"
WIDE_RANGE = 1000  # an open range this wide is "everything" (Fedora Workstation opens 1025-65535)


def _kv(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            out[key.strip()] = value.strip().strip("\"'")
    return out


def port_span(port: str) -> int:
    """How many ports ``1025-65535/tcp`` or ``22/tcp`` covers (0 when it isn't a port)."""
    head = port.split("/")[0].replace(":", "-")
    low, _, high = head.partition("-")
    try:
        return int(high or low) - int(low) + 1
    except ValueError:
        return 0


def _ssh_rows(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        r
        for r in rules
        if r.get("direction", "in") == "in"
        and r.get("action") == "allow"
        and (str(r.get("port")) in {"22", "ssh", "OpenSSH"})
    ]


def ufw_checks(view: dict[str, Any], root: Path) -> list[NetCheck]:
    out: list[NetCheck] = []
    defaults = view.get("defaults") or {}
    ipv6 = _kv(root / "etc/default/ufw").get("IPV6", "yes").lower()
    out.append(
        NetCheck(
            "fw:ipv6",
            GROUP,
            "IPv6 filtered",
            "ok" if ipv6 == "yes" else "warn",
            "UFW applies its rules to IPv6 too."
            if ipv6 == "yes"
            else "UFW ignores IPv6 (IPV6=no), so IPv6 connections skip every rule.",
            "" if ipv6 == "yes" else "Use safe defaults turns IPv6 filtering on.",
            action="" if ipv6 == "yes" else "fw-defaults",
        )
    )
    for key, title, why in (
        (
            "incoming",
            "Incoming blocked",
            "Connections nobody asked for are refused unless a rule allows them.",
        ),
        (
            "routed",
            "Forwarding blocked",
            "This computer passes no traffic between networks unless a rule allows it.",
        ),
    ):
        word = str(defaults.get(key) or "")
        good = word in {"deny", "reject"}
        out.append(
            NetCheck(
                f"fw:{key}",
                GROUP,
                title,
                "ok" if good or not word else "warn",
                why if good else f"The default is {word or '?'}.",
                "" if good else "Use safe defaults blocks it.",
                action="" if good or not word else "fw-defaults",
            )
        )
    level = _kv(root / "etc/ufw/ufw.conf").get("LOGLEVEL", "low").lower()
    out.append(
        NetCheck(
            "fw:logging",
            GROUP,
            "Blocked connections logged",
            "info" if level == "off" else "ok",
            "Logging is off, so blocked attempts leave no trace."
            if level == "off"
            else f"Blocked attempts go to the system log (level {level}).",
            "Use safe defaults turns low logging on." if level == "off" else "",
            action="fw-defaults" if level == "off" else "",
        )
    )
    open_rows = [
        r
        for r in view.get("rules") or []
        if r.get("direction", "in") == "in"
        and r.get("action") == "allow"
        and r.get("source") == "anywhere"
    ]
    if open_rows:
        ports = ", ".join(f"{r.get('port')}/{r.get('proto')}" for r in open_rows[:6])
        out.append(
            NetCheck(
                "fw:open",
                GROUP,
                "Open to everyone",
                "info",
                f"Anyone who can reach this computer can connect to {ports}.",
                "Change a rule's source to your home network (for example 192.168.1.0/24) "
                "if only it needs them.",
            )
        )
    ssh = _ssh_rows(view.get("rules") or [])
    if ssh and view.get("ssh_in_use"):
        out.append(
            NetCheck(
                "fw:ssh",
                GROUP,
                "SSH password guessing slowed",
                "warn",
                "SSH is open with no limit, so a bot can try passwords as fast as it likes.",
                "Limit SSH allows 6 new connections per 30 seconds from one address.",
                action="ssh-limit",
            )
        )
    return out


def firewalld_checks(view: dict[str, Any]) -> list[NetCheck]:
    zones = view.get("zones") or []
    zone = next((z for z in zones if z.get("default")), None)
    if zone is None:
        return []
    name = str(zone.get("name"))
    wide = [p for p in zone.get("ports") or [] if port_span(str(p)) >= WIDE_RANGE]
    state: State
    if str(zone.get("target")).upper() == "ACCEPT":
        state, detail = "warn", f"The default zone {name} accepts every connection."
    elif wide:
        state, detail = "warn", f"The default zone {name} opens {', '.join(wide)} to everyone."
    else:
        state, detail = "ok", f"The default zone {name} only opens what you chose."
    return [
        NetCheck(
            "fw:zone",
            GROUP,
            "Incoming blocked",
            state,
            detail,
            "" if state == "ok" else "Use safe defaults closes it.",
            action="" if state == "ok" else "fw-defaults",
        )
    ]


def docker_check(root: Path) -> list[NetCheck]:
    if not (root / "run/docker.sock").exists():
        return []
    return [
        NetCheck(
            "fw:docker",
            GROUP,
            "Docker ports",
            "info",
            "Docker is running. Ports it publishes (-p) skip the firewall.",
            "Publish them on 127.0.0.1 only (-p 127.0.0.1:8080:80) unless others need them.",
        )
    ]


def firewall_checks(view: dict[str, Any], root: Path = Path("/")) -> list[NetCheck]:
    """Checks for the firewall ``view`` (``firewall_overview()``'s dict)."""
    if not view.get("on"):
        return [
            NetCheck(
                "fw:on",
                GROUP,
                "Firewall on",
                "warn",
                "The firewall is off, so every listening program can be reached.",
                "Turn it on above.",
            ),
            *docker_check(root),
        ]
    backend = view.get("backend")
    checks = ufw_checks(view, root) if backend == "ufw" else firewalld_checks(view)
    return [*checks, *docker_check(root)]


__all__ = ["firewall_checks", "port_span"]
