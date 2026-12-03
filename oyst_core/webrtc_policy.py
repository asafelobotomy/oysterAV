"""Browser WebRTC policy: stop web pages learning this computer's local or real IP through WebRTC.

System-wide browser policies, which every profile reads:

- Firefox: ``/etc/firefox/policies/policies.json`` ``Preferences``
  ``media.peerconnection.ice.default_address_only`` (only the interface the default route uses,
  so the VPN's while one is up) and ``media.peerconnection.ice.no_host`` (no local addresses).
  Both as ``default``: a person can still change them in about:config. An existing policies.json
  is merged, and undo removes only these two keys.
- Chromium, Chrome, Brave: a managed policy file ``oysterav-webrtc.json`` with
  ``WebRtcIPHandling: default_public_interface_only``. Chromium then shows "Managed by your
  organisation" in its menu. Calls and meetings keep working.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIREFOX_POLICIES = Path("/etc/firefox/policies/policies.json")
CHROMIUM_DIRS = (
    Path("/etc/chromium/policies/managed"),
    Path("/etc/opt/chrome/policies/managed"),
    Path("/etc/brave/policies/managed"),
)
CHROMIUM_FILE = "oysterav-webrtc.json"
FIREFOX_PREFS = {
    "media.peerconnection.ice.default_address_only": {"Value": True, "Status": "default"},
    "media.peerconnection.ice.no_host": {"Value": True, "Status": "default"},
}
CHROMIUM_POLICY = {"WebRtcIPHandling": "default_public_interface_only"}
FIXES = ("webrtc-on", "webrtc-off")


def _load(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError:
        raise ValueError("policies.json isn't valid JSON; leaving it alone") from None
    if not isinstance(data, dict):
        raise ValueError("policies.json isn't a JSON object; leaving it alone")
    return data


def firefox_merge(text: str, *, on: bool) -> str:
    """Firefox's policies.json with oysterAV's two prefs added (``on``) or removed."""
    data = _load(text)
    policies = data.setdefault("policies", {})
    if not isinstance(policies, dict):
        raise ValueError("policies.json's policies isn't an object; leaving it alone")
    prefs = policies.setdefault("Preferences", {})
    if not isinstance(prefs, dict):
        raise ValueError("policies.json's Preferences isn't an object; leaving it alone")
    for key, value in FIREFOX_PREFS.items():
        if on:
            prefs[key] = value
        else:
            prefs.pop(key, None)
    if not prefs:
        policies.pop("Preferences", None)
    return json.dumps(data, indent=2) + "\n"


def chromium_text() -> str:
    return json.dumps(CHROMIUM_POLICY, indent=2) + "\n"


def browsers_found(root: Path = Path("/")) -> list[str]:
    """Which browsers are installed (by their usual binaries)."""
    found = []
    for name, paths in (
        ("Firefox", ("usr/bin/firefox", "usr/lib/firefox/firefox")),
        ("Chromium", ("usr/bin/chromium",)),
        ("Chrome", ("usr/bin/google-chrome-stable", "opt/google/chrome/chrome")),
        ("Brave", ("usr/bin/brave", "usr/bin/brave-browser", "opt/brave.com/brave/brave")),
    ):
        if any((root / p).exists() for p in paths):
            found.append(name)
    return found


def policy_on(root: Path = Path("/")) -> bool:
    """oysterAV's WebRTC policy is in place (its Firefox prefs or a Chromium file)."""
    if any((root / d.relative_to("/") / CHROMIUM_FILE).is_file() for d in CHROMIUM_DIRS):
        return True
    try:
        data = json.loads((root / FIREFOX_POLICIES.relative_to("/")).read_text(encoding="utf-8"))
        prefs = data["policies"]["Preferences"]
        return all(key in prefs for key in FIREFOX_PREFS)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def webrtc_check(root: Path = Path("/")) -> list[Any]:
    from oyst_core.net_check import NetCheck

    browsers = browsers_found(root)
    if not browsers:
        return []
    if policy_on(root):
        return [
            NetCheck(
                "webrtc",
                "Privacy",
                "Browser IP leaks",
                "ok",
                "Web pages can't learn your local address or go around the VPN through WebRTC.",
                action="webrtc-off",
            )
        ]
    return [
        NetCheck(
            "webrtc",
            "Privacy",
            "Browser IP leaks",
            "info",
            "Through WebRTC, any web page can learn your local address, and your real one "
            f"around a VPN ({', '.join(browsers)}).",
            "Stop browser IP leaks sets a policy for every profile. Calls keep working.",
            action="webrtc-on",
        )
    ]


__all__ = [
    "CHROMIUM_DIRS",
    "CHROMIUM_FILE",
    "FIREFOX_POLICIES",
    "FIXES",
    "browsers_found",
    "chromium_text",
    "firefox_merge",
    "policy_on",
    "webrtc_check",
]
