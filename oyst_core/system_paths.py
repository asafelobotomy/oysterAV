"""Root-owned paths shared by the helper, the guard and the unprivileged side.

Read as module attributes (``system_paths.VAULT_DIR``) so tests can point them
somewhere else. Nothing here honours the environment: the root helper must not
be steered by its caller.
"""

from __future__ import annotations

from pathlib import Path

STATE_DIR = Path("/var/lib/oysterav")
# Sealed quarantine files and vault.db; root only (0700).
VAULT_DIR = STATE_DIR / "quarantine"
# World-readable: a change counter and how many entries each user has.
VAULT_STAMP = STATE_DIR / "vault.json"
# World-readable: SHA-256 of files an administrator said to stop flagging.
ALLOWED_FILE = STATE_DIR / "allowed.json"
# World-readable: what the guard found on its last run.
GUARD_STATE = STATE_DIR / "guard.json"
# World-readable: things the guard put right, and who turned protection off.
TAMPER_LOG = STATE_DIR / "tamper.jsonl"
# One file per person (0600, theirs) and all.json: what root did or found (root_alerts.py).
ALERTS_DIR = STATE_DIR / "alerts"
POLICY_FILE = Path("/etc/oysterav/policy.toml")
SYSTEMD_DIR = Path("/etc/systemd/system")

GUARD_TIMER = "oysterav-guard.timer"
GUARD_SERVICE = "oysterav-guard.service"
SCAN_TIMER = "oysterav-scan.timer"
SCAN_SERVICE = "oysterav-scan.service"
