"""Detached idle reaper for oysterAV's scan engine (``python -m oyst_core.packs.clamd_reaper``)."""

from __future__ import annotations

from oyst_core.packs import clamd_engine

if __name__ == "__main__":
    clamd_engine.reap()
