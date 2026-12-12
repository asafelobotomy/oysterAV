"""OpenSnitch rules oysterAV writes, and the apps that must stay online ("essentials").

OpenSnitch checks rules in name order: the first matching rule that blocks, or that is marked
"precedence", decides. oysterAV's own rules are named ``oysterav-...`` so they're easy to tell
apart, and its allow rules carry precedence, so they win over the catch-all below.

"Block apps I haven't allowed" is one catch-all deny rule (``zz-oysterav-block-the-rest``,
sorted last) rather than OpenSnitch's DefaultAction=deny, because:
- a connection a rule blocks is listed in OpenSnitch's recent connections (one DefaultAction
  drops is not), so oysterAV can show what was blocked;
- DefaultAction also applies to traffic with no app behind it, like the kernel's WireGuard
  (Proton VPN), which would cut the VPN. A rule only matches connections that have an app.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PREFIX = "oysterav-"
CATCH_ALL = "zz-oysterav-block-the-rest"
RULES_DIR = Path("/etc/opensnitchd/rules")
CONFIG = Path("/etc/opensnitchd/default-config.json")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+@:()-]{0,119}$")
PATH_RE = re.compile(r"^/[^\x00-\x1f\x7f]{1,300}$")
PYTHON = r"^/usr/bin/python3(\.[0-9]+)?$"

# id -> label, why, process.path regexp, optional (path, command) regexps, paths that show it's here
ESSENTIALS: dict[str, dict[str, Any]] = {
    "network": {
        "label": "Network basics",
        "why": "Name lookups, Wi-Fi, network time",
        "path": r"^/usr/(lib/systemd/systemd-(resolved|timesyncd|networkd)|bin/(NetworkManager|"
        r"dhcpcd|wpa_supplicant|iwd|avahi-daemon))$",
        "found": ["/usr/lib/systemd/systemd-resolved", "/usr/bin/NetworkManager"],
    },
    "updates": {
        "label": "System updates",
        "why": "pacman, paru, Flatpak, Git and the virus signature updates",
        "path": r"^/usr/(bin/(pacman|paru|yay|curl|wget|git|gpg|dirmngr|flatpak|fwupdmgr|freshclam|"
        r"bindle|bindleup)|lib/(git-core/git-remote-https?|flatpak-system-helper|fwupd/fwupd|"
        r"gnupg/dirmngr))$",
        "found": ["/usr/bin/pacman"],
    },
    "claude": {
        "label": "Claude",
        "why": "Claude's app, Claude Code and its workspace",
        "path": r"^(/usr/lib/claude-desktop/.*|/usr/bin/claude(-desktop)?|/opt/Claude/.*|"
        r"/home/[^/]+/\.local/share/claude/versions/[^/]+)$",
        "cmd": [(r"^/usr/bin/qemu-system-[a-z0-9_]+$", r"(?i)claude")],
        "cmd_labels": ["Claude's workspace"],
        "found": ["/usr/lib/claude-desktop", "/usr/bin/claude-desktop", "/opt/Claude"],
    },
    "tailscale": {
        "label": "Tailscale",
        "why": "Your Tailscale devices",
        "path": r"^/usr/(bin|sbin)/tailscaled?$",
        "found": ["/usr/bin/tailscaled"],
    },
    "vpn": {
        "label": "VPN",
        "why": "Proton VPN, OpenVPN and WireGuard tools",
        "path": r"^/usr/(bin|sbin)/(openvpn|wg|wg-quick|wireguard-go|openconnect|charon|"
        r"charon-nm|protonvpn)$|^/usr/lib/(nm-openvpn-service|NetworkManager/nm-openvpn-service"
        r"|strongswan/charon.*)$",
        "cmd": [(PYTHON, r"(?i)proton[-_.]?vpn")],
        "cmd_labels": ["Proton VPN app"],
        "found": ["/usr/bin/openvpn", "/usr/bin/wg", "/usr/bin/protonvpn-app"],
    },
}


def now() -> str:
    return datetime.now(UTC).astimezone().isoformat(timespec="seconds")


def slug(path: str) -> str:
    """A short stable name for an app path: the file name plus a hash of the whole path."""
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(path).name)[:40].strip("-.") or "app"
    return f"{base}-{hashlib.sha256(path.encode()).hexdigest()[:8]}"


def _op(operand: str, data: str, kind: str = "regexp") -> dict[str, Any]:
    return {"type": kind, "operand": operand, "data": data, "sensitive": False, "list": []}


def _rule(name: str, action: str, op: dict[str, Any], desc: str, *, first: bool) -> dict[str, Any]:
    stamp = now()
    return {
        "created": stamp,
        "updated": stamp,
        "name": name,
        "description": desc,
        "action": action,
        "duration": "always",
        "operator": op,
        "enabled": True,
        "precedence": first,
        "nolog": action == "allow",
    }


def essential_rules(eid: str) -> list[dict[str, Any]]:
    """The allow rules for one essential: one by app path, one per (app, command line) pair."""
    item = ESSENTIALS[eid]
    desc = f"Written by oysterAV: keep {item['label']} online ({item['why']})."
    rules = [
        _rule(f"{PREFIX}allow-{eid}", "allow", _op("process.path", item["path"]), desc, first=True)
    ]
    for n, (path_re, cmd_re) in enumerate(item.get("cmd", []), start=1):
        both = {
            "type": "list",
            "operand": "list",
            "data": "",
            "sensitive": False,
            "list": [_op("process.path", path_re), _op("process.command", cmd_re)],
        }
        rules.append(_rule(f"{PREFIX}allow-{eid}-{n}", "allow", both, desc, first=True))
    return rules


def app_rule(action: str, path: str) -> dict[str, Any]:
    """Allow or block one app by its exact path."""
    if action not in ("allow", "block") or not PATH_RE.match(path) or "/../" in path:
        raise ValueError("Choose an app by its full path.")
    verb = "Allow" if action == "allow" else "Block"
    return _rule(
        f"{PREFIX}{action}-{slug(path)}",
        "allow" if action == "allow" else "deny",
        _op("process.path", path, "simple"),
        f"Written by oysterAV: {verb.lower()} {path} from going online.",
        first=action == "allow",
    )


def catch_all() -> dict[str, Any]:
    return _rule(
        CATCH_ALL,
        "deny",
        {"type": "simple", "operand": "true", "data": "", "sensitive": False, "list": []},
        "Written by oysterAV: block every app that no rule allows.",
        first=False,
    )


def rule_app(rule: dict[str, Any]) -> str:
    """The one app a rule names by its exact path, or "" (a pattern, or not about an app)."""
    op = rule.get("operator") or {}
    for item in [op, *(op.get("list") or [])]:
        if item.get("operand") == "process.path" and item.get("type") == "simple":
            return str(item.get("data") or "")
    return ""


def rule_label(rule: dict[str, Any]) -> str:
    """What the rules list calls a rule: an essential's name, an app's file name, or the rule's."""
    name = str(rule.get("name") or "")
    if name == CATCH_ALL:
        return "every other app"
    for eid, item in ESSENTIALS.items():
        if name == f"{PREFIX}allow-{eid}":
            return str(item["label"])
        tail = name.removeprefix(f"{PREFIX}allow-{eid}-")
        if tail != name and tail.isdigit() and 0 < int(tail) <= len(item.get("cmd_labels", [])):
            return str(item["cmd_labels"][int(tail) - 1])
    app = rule_app(rule)
    return Path(app).name if app else name


def rule_about(rule: dict[str, Any]) -> str:
    """Why oysterAV wrote a rule, in words ("" for rules that aren't its essentials)."""
    name = str(rule.get("name") or "")
    for eid, item in ESSENTIALS.items():
        if name == f"{PREFIX}allow-{eid}" or name.startswith(f"{PREFIX}allow-{eid}-"):
            return str(item["why"])
    return "Every app no rule above allows" if name == CATCH_ALL else ""


def rule_target(rule: dict[str, Any]) -> str:
    """What a rule matches, in a few words (for the rules list)."""
    op = rule.get("operator") or {}
    if op.get("operand") == "true":
        return "Every app"
    parts = op.get("list") or [op]
    words = []
    for item in parts[:3]:
        operand = str(item.get("operand") or "")
        data = str(item.get("data") or "")
        words.append(f"{operand.replace('process.', 'app ').replace('dest.', 'to ')} {data}")
    return " and ".join(w.strip() for w in words)[:160]


def matches(rule: dict[str, Any], path: str) -> bool:
    """Does an enabled rule name this app by path (simple or pattern)?"""
    op = rule.get("operator") or {}
    for item in [op, *(op.get("list") or [])]:
        if item.get("operand") != "process.path":
            continue
        data = str(item.get("data") or "")
        if item.get("type") == "simple" and data == path:
            return True
        if item.get("type") == "regexp":
            try:
                if re.search(data, path):
                    return True
            except re.error:
                continue
    return False
