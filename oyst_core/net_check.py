"""One row of the Firewall tab's check-up: a hardening ``Check`` plus the fix button it offers."""

from __future__ import annotations

from dataclasses import dataclass

from oyst_core.hardening import Check


@dataclass(frozen=True)
class NetCheck(Check):
    # The `hardening set` action that fixes this ("" when there is no button, only advice).
    action: str = ""


__all__ = ["NetCheck"]
