"""Two more browser policy packs beside the WebRTC one (``oyst_core.webrtc_policy``).

- ``browser-dns-on``: browsers use the system's DNS, so private DNS and a VPN's DNS apply to them
  too. Firefox ``DNSOverHTTPS`` ``Enabled: false`` (its own DNS-over-HTTPS provider would go
  around them); Chromium-family ``DnsOverHttpsMode: off``. Offered only while private DNS is on:
  without it, a browser's own encrypted DNS is the more private choice.
- ``browser-privacy-on``: telemetry and studies off, tracking protection kept on (Firefox);
  usage reports and URL-keyed data collection off, third-party cookies blocked (Chromium-family).
  Safe Browsing is left as it is: it protects against malware and phishing.

Firefox keys are merged into ``/etc/firefox/policies/policies.json`` (a person can't change a
policy-set value in the browser; ``Locked: false`` where the policy has it). Undo removes only
keys that still hold oysterAV's value. Chromium-family browsers get one managed file per pack.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from oyst_core.net_check import NetCheck
from oyst_core.webrtc_policy import CHROMIUM_DIRS, FIREFOX_POLICIES, _load, browsers_found

PACKS: dict[str, dict[str, Any]] = {
    "dns": {
        "firefox": {"DNSOverHTTPS": {"Enabled": False, "Locked": False}},
        "chromium": {"DnsOverHttpsMode": "off"},
    },
    "privacy": {
        "firefox": {
            "DisableTelemetry": True,
            "DisableFirefoxStudies": True,
            "EnableTrackingProtection": {
                "Value": True,
                "Cryptomining": True,
                "Fingerprinting": True,
                "Locked": False,
            },
        },
        "chromium": {
            "MetricsReportingEnabled": False,
            "UrlKeyedAnonymizedDataCollectionEnabled": False,
            "BlockThirdPartyCookies": True,
        },
    },
}
FIXES = ("browser-dns-on", "browser-dns-off", "browser-privacy-on", "browser-privacy-off")


def pack_of(fix: str) -> tuple[str, bool]:
    """``browser-dns-on`` -> ("dns", True)."""
    name, _, verb = fix.removeprefix("browser-").rpartition("-")
    return name, verb == "on"


def chromium_file(pack: str) -> str:
    return f"oysterav-{pack}.json"


def chromium_text(pack: str) -> str:
    return json.dumps(PACKS[pack]["chromium"], indent=2) + "\n"


def firefox_merge(text: str, pack: str, *, on: bool) -> str:
    """policies.json with the pack's policies added, or removed where they are still ours."""
    data = _load(text)
    policies = data.setdefault("policies", {})
    if not isinstance(policies, dict):
        raise ValueError("policies.json's policies isn't an object; leaving it alone")
    for key, value in PACKS[pack]["firefox"].items():
        if on:
            policies[key] = value
        elif policies.get(key) == value:
            del policies[key]
    return json.dumps(data, indent=2) + "\n"


def pack_on(pack: str, root: Path = Path("/")) -> bool:
    name = chromium_file(pack)
    if any((root / d.relative_to("/") / name).is_file() for d in CHROMIUM_DIRS):
        return True
    try:
        data = json.loads((root / FIREFOX_POLICIES.relative_to("/")).read_text(encoding="utf-8"))
        policies = data["policies"]
        return all(policies.get(k) == v for k, v in PACKS[pack]["firefox"].items())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def browser_checks(private_dns: bool, root: Path = Path("/")) -> list[NetCheck]:
    """Rows for the two packs (none when no browser is installed)."""
    browsers = browsers_found(root)
    if not browsers:
        return []
    names = ", ".join(browsers)
    rows = []
    if pack_on("dns", root):
        rows.append(
            NetCheck(
                "browser:dns",
                "Privacy",
                "Browsers follow private DNS",
                "ok",
                "Browsers look names up through this computer's DNS, so private DNS and your "
                "VPN's DNS apply to them.",
                action="browser-dns-off",
            )
        )
    elif private_dns:
        rows.append(
            NetCheck(
                "browser:dns",
                "Privacy",
                "Browsers follow private DNS",
                "info",
                f"{names} can send lookups to their own encrypted DNS provider, around private "
                "DNS and your VPN's DNS.",
                "Make browsers use this computer's DNS.",
                action="browser-dns-on",
            )
        )
    on = pack_on("privacy", root)
    rows.append(
        NetCheck(
            "browser:privacy",
            "Privacy",
            "Browser tracking and telemetry",
            "ok" if on else "info",
            (
                "Browsers send no usage reports, keep tracking protection on, and Chromium-family "
                "browsers block third-party cookies. Safe Browsing stays on."
                if on
                else f"Browsers ({names}) send usage reports by default, and Chromium-family "
                "browsers allow third-party cookies that follow you between sites."
            ),
            "" if on else "Turn telemetry off and block trackers. Safe Browsing stays on.",
            action="browser-privacy-off" if on else "browser-privacy-on",
        )
    )
    return rows


__all__ = [
    "FIXES",
    "PACKS",
    "browser_checks",
    "chromium_file",
    "chromium_text",
    "firefox_merge",
    "pack_of",
    "pack_on",
]
