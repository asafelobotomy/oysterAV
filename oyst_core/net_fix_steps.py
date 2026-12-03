"""What ``fw-defaults`` and ``ssh-limit`` would do, worked out from the firewall's own state.

Pure functions over text the caller read (UFW's files, ``ufw show added``, ``firewall-cmd``
output), so the plan the user sees and the root helper that acts compute the same steps from the
same rules. A step is ``(label, argv)``; argv[0] is ``ufw`` / ``firewall-cmd``, or ``edit-ipv6``
for the one file edit (/etc/default/ufw's ``IPV6=yes``) the helper does itself, or
``readd-rules`` (run each saved rule again so it gets its IPv6 twin).
"""

from __future__ import annotations

import re
import shlex

from oyst_core.net_fw_checks import WIDE_RANGE, port_span

Step = tuple[str, list[str]]
FIXES = ("fw-defaults", "ssh-limit")
_SSH_SPECS = {"22", "22/tcp", "ssh", "OpenSSH", "ssh/tcp"}
_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?/(tcp|udp|sctp|dccp)$")


def kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            out[key.strip()] = value.strip().strip("\"'")
    return out


def set_ipv6_yes(text: str) -> str:
    """/etc/default/ufw with ``IPV6=yes`` (the line replaced in place, or added)."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip().startswith("IPV6="):
            lines[i] = "IPV6=yes"
            break
    else:
        lines.append("IPV6=yes")
    return "\n".join(lines) + "\n"


def ufw_default_steps(defaults_text: str, conf_text: str, *, active: bool) -> list[Step]:
    values = kv(defaults_text)
    steps: list[Step] = []
    if values.get("IPV6", "yes").lower() != "yes":
        steps.append(("Filter IPv6 too (IPV6=yes in /etc/default/ufw)", ["edit-ipv6"]))
    if values.get("DEFAULT_INPUT_POLICY", "DROP").upper() == "ACCEPT":
        steps.append(("Block incoming connections", ["ufw", "default", "deny", "incoming"]))
    if values.get("DEFAULT_FORWARD_POLICY", "DROP").upper() == "ACCEPT":
        steps.append(("Block forwarding", ["ufw", "default", "deny", "routed"]))
    if kv(conf_text).get("LOGLEVEL", "low").lower() == "off":
        steps.append(("Log blocked connections (low)", ["ufw", "logging", "low"]))
    if active and steps and steps[0][1] == ["edit-ipv6"]:
        steps.append(("Reload UFW so IPv6 rules load", ["ufw", "reload"]))
        # Rules added while IPv6 was off exist for IPv4 only; adding them again adds the IPv6 twin.
        steps.append(("Apply your existing rules to IPv6 too", ["readd-rules"]))
    return steps


def readd_argvs(show_added: str) -> list[list[str]]:
    """Each ``ufw ...`` rule of ``ufw show added``, as an argv to run again."""
    out: list[list[str]] = []
    for line in show_added.splitlines():
        try:
            words = shlex.split(line)
        except ValueError:
            continue
        if (
            len(words) >= 3
            and words[0] == "ufw"
            and words[1] in {"allow", "deny", "reject", "limit"}
        ):
            out.append(words)
    return out


def ssh_allow_specs(show_added: str) -> list[str]:
    """Port specs of ``ufw allow [in] SPEC`` lines for SSH open to anyone (no ``from``)."""
    specs: list[str] = []
    for line in show_added.splitlines():
        words = line.split()
        if len(words) < 3 or words[:2] != ["ufw", "allow"]:
            continue
        rest = words[2:]
        if rest[0] == "in":
            rest = rest[1:]
        if len(rest) == 1 and rest[0] in _SSH_SPECS and rest[0] not in specs:
            specs.append(rest[0])
    return specs


def ufw_ssh_steps(show_added: str) -> list[Step]:
    specs = ssh_allow_specs(show_added)
    if not specs:
        return []
    # `ufw limit 22/tcp` turns an `allow 22/tcp` into a limit in place; other spellings
    # (22 any-proto, OpenSSH) go only after the limit is there, so SSH is never closed.
    steps: list[Step] = [("Limit SSH (22/tcp) to 6 tries per 30 s", ["ufw", "limit", "22/tcp"])]
    steps.extend(
        (f"Remove the unlimited allow {spec}", ["ufw", "delete", "allow", spec])
        for spec in specs
        if spec != "22/tcp"
    )
    return steps


def firewalld_default_steps(
    default_zone: str, zone_target: str, zone_ports: list[str], log_denied: str
) -> list[Step]:
    steps: list[Step] = []
    if not _ZONE_RE.match(default_zone):
        return steps
    if zone_target.upper() == "ACCEPT":
        steps.append(
            ("Make public the default zone", ["firewall-cmd", "--set-default-zone=public"])
        )
    else:
        for port in zone_ports:
            if _PORT_RE.match(port) and port_span(port) >= WIDE_RANGE:
                steps.append(
                    (
                        f"Close {port} in {default_zone}",
                        [
                            "firewall-cmd",
                            "--permanent",
                            f"--zone={default_zone}",
                            f"--remove-port={port}",
                        ],
                    )
                )
        if steps:
            steps.append(("Reload firewalld", ["firewall-cmd", "--reload"]))
    if log_denied.strip() == "off":
        steps.append(("Log blocked connections", ["firewall-cmd", "--set-log-denied=unicast"]))
    return steps


__all__ = [
    "FIXES",
    "firewalld_default_steps",
    "readd_argvs",
    "set_ipv6_yes",
    "ssh_allow_specs",
    "ufw_default_steps",
    "ufw_ssh_steps",
]
