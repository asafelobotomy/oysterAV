"""Ask the AUR about your installed AUR packages (only when the person asks: ``--online``).

It sends the names of your foreign packages to aur.archlinux.org, the same request every AUR
helper makes, in batches of 100. What it reports:

* gone from the AUR: packages are removed for many reasons, malware among them;
* orphaned: nobody maintains it, so anyone can adopt it and push a change (the June 2026
  wave took over orphans with users);
* a new maintainer since oysterAV last looked: review the next update before installing it.

Maintainers seen are kept in ``~/.local/share/oysterav/aur-maintainers.json``.
"""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

from oyst_core.aur_check import Hit
from oyst_core.config_io import data_dir
from oyst_core.net_util import https_urlopen, read_limited

RPC = "https://aur.archlinux.org/rpc/v5/info"
BATCH = 100
TIMEOUT_S = 20
MAX_BYTES = 4 * 1024 * 1024


def state_path() -> Path:
    return data_dir() / "aur-maintainers.json"


def fetch(names: list[str]) -> dict[str, dict[str, Any]] | None:
    """name -> AUR info; None when the AUR couldn't be reached."""
    out: dict[str, dict[str, Any]] = {}
    for i in range(0, len(names), BATCH):
        query = urllib.parse.urlencode([("arg[]", n) for n in names[i : i + BATCH]])
        try:
            with https_urlopen(f"{RPC}?{query}", timeout=TIMEOUT_S) as res:
                doc = json.loads(read_limited(res, MAX_BYTES).decode("utf-8"))
        except (OSError, ValueError):
            return None
        for item in doc.get("results") or []:
            if isinstance(item, dict) and isinstance(item.get("Name"), str):
                out[item["Name"]] = item
    return out


def _load_state() -> dict[str, str]:
    try:
        data = json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def judge(
    foreign: list[str], info: dict[str, dict[str, Any]], seen: dict[str, str]
) -> tuple[list[Hit], dict[str, str]]:
    hits: list[Hit] = []
    now = dict(seen)
    for name in sorted(foreign):
        item = info.get(name)
        if item is None:
            note = (
                "No longer on the AUR. Packages are removed for many reasons, malware among them."
            )
            hits.append(Hit(f"aur-gone-{name}", name, "info", note))
            continue
        maintainer = item.get("Maintainer")
        if not maintainer:
            note = "Orphaned: anyone can adopt it and change it. bindleUP reviews its updates."
            hits.append(Hit(f"aur-orphan-{name}", name, "info", note))
            continue
        before = seen.get(name)
        if before and before != maintainer:
            note = (
                f"New maintainer since oysterAV last looked ({before} → {maintainer}). Review the "
                "next update before installing it (bindle review)."
            )
            hits.append(Hit(f"aur-owner-{name}", name, "warn", note))
        now[name] = str(maintainer)
    return hits, now


def run(foreign: list[str]) -> tuple[list[Hit], str]:
    """(hits, problem). Only for packages that look like AUR ones (not -git local builds)."""
    if not foreign:
        return [], ""
    info = fetch(foreign)
    if info is None:
        return [], "Couldn't reach the AUR; the AUR status wasn't checked."
    hits, state = judge(foreign, info, _load_state())
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return hits, ""


__all__ = ["fetch", "judge", "run"]
