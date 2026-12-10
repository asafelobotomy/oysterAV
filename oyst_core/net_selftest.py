"""Opt-in "what the internet sees" check (config ``firewall.self_test``, off by default).

When on, the firewall check-up asks ``https://am.i.mullvad.net/json`` (Mullvad's connection
check, which works for any VPN) for the public address sites see, and looks up
``whoami.akamai.net`` through this computer's own DNS: Akamai answers with the address of the
DNS server that asked, which shows whose DNS your lookups really reach. At most once an hour;
the answer is cached in oysterAV's data folder. Off, oysterAV contacts no one for this.
"""

from __future__ import annotations

import json
import socket
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core.net_check import NetCheck

URL = "https://am.i.mullvad.net/json"
WHOAMI = "whoami.akamai.net"
MAX_AGE = 3600
GROUP = "Privacy"
Fetch = Callable[[str], str]
Resolve = Callable[[str], str]


def _fetch(url: str) -> str:
    if not url.startswith("https://"):
        raise ValueError("only https")
    req = urllib.request.Request(url, headers={"User-Agent": "oysterAV"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310  # nosec B310 - https only
        return str(resp.read(4096).decode("utf-8", errors="replace"))


def _resolve(host: str) -> str:
    try:
        return str(socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0])
    except (OSError, IndexError):
        return ""


def _cache() -> Path:
    from oyst_core.config import data_dir

    return data_dir() / "selftest.json"


def run_test(fetch: Fetch = _fetch, resolve: Resolve = _resolve) -> dict[str, Any]:
    out: dict[str, Any] = {"at": int(time.time()), "ok": False}
    try:
        data = json.loads(fetch(URL))
        out.update(
            ok=True,
            ip=str(data.get("ip") or ""),
            country=str(data.get("country") or ""),
            org=str(data.get("organization") or ""),
            mullvad=bool(data.get("mullvad_exit_ip")),
        )
    except (OSError, ValueError, AttributeError) as exc:
        out["error"] = str(exc)[:200]
    out["resolver"] = resolve(WHOAMI)
    return out


def cached_test(
    cache: Path | None = None, fetch: Fetch = _fetch, resolve: Resolve = _resolve
) -> dict[str, Any]:
    path = cache or _cache()
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
        if time.time() - float(old.get("at", 0)) < MAX_AGE:
            return dict(old)
    except (OSError, ValueError, AttributeError):
        pass
    fresh = run_test(fetch, resolve)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(fresh), encoding="utf-8")
    except OSError:
        pass
    return fresh


def selftest_checks(result: dict[str, Any], *, vpn_up: bool) -> list[NetCheck]:
    if not result.get("ok"):
        return [
            NetCheck(
                "selftest",
                GROUP,
                "What the internet sees",
                "unknown",
                f"Couldn't ask {URL.split('/')[2]}: {result.get('error') or 'no answer'}.",
            )
        ]
    where = ", ".join(x for x in (result.get("org"), result.get("country")) if x)
    detail = f"Sites see {result.get('ip')}" + (f" ({where})" if where else "") + "."
    if result.get("resolver"):
        detail += f" Your DNS lookups reach the internet from {result['resolver']}."
    fix = ""
    if vpn_up:
        fix = "A VPN is up: both should belong to your VPN, not your internet provider."
    return [NetCheck("selftest", GROUP, "What the internet sees", "info", detail, fix)]


__all__ = ["URL", "WHOAMI", "cached_test", "run_test", "selftest_checks"]
