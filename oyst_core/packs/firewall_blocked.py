"""Connections the firewall blocked in the last day, from the kernel log (no password).

UFW logs ``[UFW BLOCK] IN=wlan0 ... SRC=a DST=b ... PROTO=TCP SPT=x DPT=22``; firewalld logs the
same fields after a ``filter_IN_<zone>_REJECT:`` (or ``_DROP``) prefix once ``LogDenied`` is on.
``journalctl -k`` works as the user for members of wheel, adm or systemd-journal (Arch, Fedora,
Debian set those ACLs); for anyone else it reads nothing, and the summary says so.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from typing import Any

_LINE_RE = re.compile(r"\[UFW BLOCK\]|filter_\w+_(?:REJECT|DROP):")
_FIELD_RE = re.compile(r"\b(SRC|DPT|PROTO|IN)=(\S*)")
MAX_LINES = 2000

Runner = Callable[[list[str]], str | None]


def parse_blocked(text: str) -> list[dict[str, str]]:
    """One dict per block line: time, src, port, proto, iface (missing fields are "")."""
    out: list[dict[str, str]] = []
    for line in text.splitlines():
        if not _LINE_RE.search(line):
            continue
        fields = dict(_FIELD_RE.findall(line))
        out.append(
            {
                "time": line.split(" ", 1)[0] if line[:4].isdigit() else "",
                "src": fields.get("SRC", ""),
                "port": fields.get("DPT", ""),
                "proto": fields.get("PROTO", "").lower(),
                "iface": fields.get("IN", ""),
            }
        )
    return out


def summarise(entries: list[dict[str, str]], *, readable: bool) -> dict[str, Any]:
    ports = Counter(f"{e['port']}/{e['proto']}" for e in entries if e["port"])
    sources = Counter(e["src"] for e in entries if e["src"])
    return {
        "readable": readable,
        "count": len(entries),
        "top_ports": [{"port": p, "count": n} for p, n in ports.most_common(5)],
        "top_sources": [{"source": s, "count": n} for s, n in sources.most_common(5)],
        "recent": entries[-10:][::-1],
    }


def blocked_summary(run: Runner) -> dict[str, Any]:
    text = run(
        [
            "journalctl",
            "-k",
            "--since=-24h",
            "--no-pager",
            "-q",
            "-o",
            "short-iso",
            "-n",
            str(MAX_LINES),
            "--grep=UFW BLOCK|filter_.*_(REJECT|DROP):",
        ]
    )
    return summarise(parse_blocked(text or ""), readable=text is not None)


__all__ = ["blocked_summary", "parse_blocked", "summarise"]
