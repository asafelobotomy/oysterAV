#!/usr/bin/env python3
"""Refresh oyst_core/threat_data/aur_campaigns.json from Arch Linux's own published list.

The June 2026 list is the official Arch HedgeDoc the AUR team keeps for that incident; the
July 2025 CHAOS RAT names come from Arch's aur-general announcement. Run before a release:

    python scripts/refresh_aur_campaigns.py
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "oyst_core" / "threat_data" / "aur_campaigns.json"
JUNE_LIST = "https://md.archlinux.org/s/SxbqukK6IA/download"
NAME = re.compile(r"^[a-z0-9@._+-]+$")


def fetch_names(url: str) -> list[str]:
    with urllib.request.urlopen(url, timeout=60) as res:  # noqa: S310 - fixed https URL
        text = res.read().decode("utf-8", "replace")
    return sorted({line.strip() for line in text.splitlines() if NAME.fullmatch(line.strip())})


def main() -> int:
    doc = json.loads(OUT.read_text(encoding="utf-8"))
    june = next(c for c in doc["campaigns"] if c["id"] == "aur-2026-06")
    names = fetch_names(JUNE_LIST)
    if len(names) < len(june["packages"]) // 2:
        print(f"refusing: only {len(names)} names fetched", file=sys.stderr)
        return 1
    june["packages"] = sorted(set(names) | set(june["packages"]))
    doc["updated"] = date.today().isoformat()
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"{len(june['packages'])} packages in the June 2026 list")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
