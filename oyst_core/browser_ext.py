"""Browser extensions: the ones that weren't installed from the store, or can read every site.

Reads each browser profile's own records, nothing else (no network, no browser running):

* Firefox family (Firefox, LibreWolf, Floorp, Zen, Mullvad Browser, Tor Browser, Flatpak
  Firefox): ``extensions.json``. ``foreignInstall`` (put there by another program) or no
  Mozilla signature is a warning.
* Chromium family (Chrome, Chromium, Brave, Vivaldi, Edge, Opera, Flatpak builds):
  ``Preferences`` / ``Secure Preferences``. Loaded unpacked or from the command line, or
  installed by another program and not from the store, is a warning.

Either kind with access to every site is a note: that is what password and session stealers
need, though many honest extensions (ad blockers, password managers) ask for it too.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIREFOX_ROOTS = (
    ".mozilla/firefox",
    ".librewolf",
    ".floorp",
    ".zen",
    ".mullvad-browser",
    ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ".var/app/io.gitlab.librewolf-community/.librewolf",
)
CHROMIUM_ROOTS = (
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware/Brave-Browser",
    ".config/vivaldi",
    ".config/microsoft-edge",
    ".config/opera",
    ".var/app/com.google.Chrome/config/google-chrome",
    ".var/app/org.chromium.Chromium/config/chromium",
    ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
)
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
# Chromium's Manifest::Location values.
CR_UNPACKED = {4, 8}  # unpacked (developer mode), command line
CR_EXTERNAL = {2, 3, 6}  # put there by another program (preferences file, registry)
CR_SKIP = {5, 10}  # component extensions that ship with the browser
MAX_PROFILES = 40


@dataclass
class Ext:
    browser: str
    profile: str
    id: str
    name: str
    state: str
    reasons: list[str]


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _wide(perms: list[Any]) -> bool:
    return any(isinstance(p, str) and p in ALL_SITES for p in perms)


def firefox(profile: Path, browser: str) -> list[Ext]:
    doc = _json(profile / "extensions.json")
    out: list[Ext] = []
    for a in (doc or {}).get("addons", []) if isinstance(doc, dict) else []:
        if not isinstance(a, dict) or a.get("type") != "extension":
            continue
        if not str(a.get("location", "")).startswith("app-profile"):
            continue  # built in to the browser
        reasons, state = [], "ok"
        if a.get("foreignInstall"):
            reasons.append("put there by another program, not installed by you from the store")
            state = "warn"
        if isinstance(a.get("signedState"), int) and a["signedState"] <= 0:
            reasons.append("not signed by Mozilla")
            state = "warn"
        perms = (a.get("userPermissions") or {}).get("origins") or []
        if _wide(perms):
            reasons.append("can read and change every website")
            state = state if state == "warn" else "info"
        name = ((a.get("defaultLocale") or {}).get("name")) or a.get("id", "?")
        out.append(Ext(browser, profile.name, str(a.get("id")), str(name), state, reasons))
    return out


def _cr_manifest(profile: Path, ext_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    manifest = entry.get("manifest")
    if isinstance(manifest, dict):
        return manifest
    folders = [Path(entry["path"])] if isinstance(entry.get("path"), str) else []
    folders += sorted((profile / "Extensions" / ext_id).glob("*"), reverse=True)
    for folder in folders:
        doc = _json(folder / "manifest.json")
        if isinstance(doc, dict):
            return doc
    return {}


def chromium(profile: Path, browser: str) -> list[Ext]:
    settings: dict[str, Any] = {}
    for name in ("Preferences", "Secure Preferences"):
        doc = _json(profile / name)
        found = (
            ((doc or {}).get("extensions") or {}).get("settings") if isinstance(doc, dict) else None
        )
        if isinstance(found, dict):
            settings.update(found)
    out: list[Ext] = []
    for ext_id, entry in settings.items():
        if not isinstance(entry, dict) or entry.get("location") in CR_SKIP:
            continue
        manifest = _cr_manifest(profile, ext_id, entry)
        if manifest.get("theme") is not None or not manifest:
            continue
        reasons, state = [], "ok"
        location = entry.get("location")
        if location in CR_UNPACKED:
            reasons.append("loaded unpacked, not from the store")
            state = "warn"
        elif location in CR_EXTERNAL and not entry.get("from_webstore"):
            reasons.append("put there by another program, not from the store")
            state = "warn"
        perms = list(manifest.get("permissions") or []) + list(
            manifest.get("host_permissions") or []
        )
        if _wide(perms):
            reasons.append("can read and change every website")
            state = state if state == "warn" else "info"
        name = manifest.get("name") or ext_id
        if isinstance(name, str) and name.startswith("__MSG_"):
            name = ext_id
        out.append(Ext(browser, profile.name, ext_id, str(name), state, reasons))
    return out


def _browser_name(root: str) -> str:
    return root.rstrip("/").split("/")[-1].lstrip(".").replace("-", " ").title()


def scan(home: Path) -> list[Ext]:
    exts: list[Ext] = []
    profiles = 0
    for root in FIREFOX_ROOTS:
        for profile in sorted((home / root).glob("*/extensions.json")):
            if profiles >= MAX_PROFILES:
                break
            profiles += 1
            exts += firefox(profile.parent, _browser_name(root.split("/firefox")[0]))
    for root in CHROMIUM_ROOTS:
        for prefs in sorted((home / root).glob("*/Preferences")):
            if profiles >= MAX_PROFILES:
                break
            profiles += 1
            exts += chromium(prefs.parent, _browser_name(root))
    return exts


__all__ = ["Ext", "chromium", "firefox", "scan"]
