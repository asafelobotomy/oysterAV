"""Root-only account checks for the weekly integrity sweep: what a user can't read.

* Accounts that can sign in with an empty password (``/etc/shadow`` field empty).
* sudo rules with ``NOPASSWD`` (any program you run can become root without asking).
* Network-facing system services that systemd rates above 8 for exposure.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

NOLOGIN = ("nologin", "/bin/false", "/usr/bin/false")


def empty_passwords(root: Path = Path("/")) -> list[str]:
    shells: dict[str, str] = {}
    try:
        for line in (root / "etc/passwd").read_text(encoding="utf-8").splitlines():
            parts = line.split(":")
            if len(parts) >= 7:
                shells[parts[0]] = parts[6]
        lines = (root / "etc/shadow").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "":
            shell = shells.get(parts[0], "")
            if shell and not shell.endswith(NOLOGIN):
                out.append(parts[0])
    return out


def nopasswd_rules(root: Path = Path("/")) -> list[str]:
    files = [root / "etc/sudoers", *sorted((root / "etc/sudoers.d").glob("*"))]
    out = []
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            text = line.split("#", 1)[0].strip()
            if "NOPASSWD" in text:
                out.append(f"/{path.relative_to(root)}:{n}: {text[:120]}")
    return out


def exposed_services() -> list[dict[str, Any]]:
    from oyst_core.listening import EXPOSED, listeners

    return [
        {"unit": x.unit, "ports": sorted(x.ports), "program": x.program, "score": x.score}
        for x in listeners()
        if x.score is not None and x.score > EXPOSED
    ]


def sweep() -> dict[str, Any]:
    return {
        "empty_passwords": empty_passwords(),
        "nopasswd": nopasswd_rules()[:20],
        "exposed": exposed_services()[:20],
    }


__all__ = ["empty_passwords", "exposed_services", "nopasswd_rules", "sweep"]
