"""One read of OpenSnitch for uQ Settings (``oyst-cli firewall apps overview``), as the user.

OpenSnitch is the per-app firewall: it decides, app by app, which outgoing connections go out.
This read joins what systemd says (installed, running), its settings file (world-readable), and
what the daemon itself reports (rules, recent connections) through ``snitch_peek``. Connections a
rule blocked are kept in ``~/.local/state/oysterav/opensnitch-blocked.json`` because the daemon
forgets each batch once it has handed it over.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from oyst_core import snitch_rules as sr
from oyst_core.privileged.runner import run_command
from oyst_core.snitch_peek import PeekError, peek

UNIT = "opensnitchd"
KEEP_BLOCKED = 60
DENY = ("deny", "reject")


def _state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "oysterav"


def blocked_cache() -> Path:
    return _state_dir() / "opensnitch-blocked.json"


def _systemctl(verb: str) -> str:
    try:
        return run_command(["systemctl", verb, UNIT], timeout=10).stdout.strip()
    except (ValueError, OSError):
        return ""


def read_config(path: Path = sr.CONFIG) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _blocked_rows(stats: dict[str, Any] | None) -> list[dict[str, Any]]:
    rows = []
    for ev in (stats or {}).get("events", []):
        rule = ev.get("rule") or {}
        if rule.get("action") not in DENY:
            continue
        con = ev.get("connection") or {}
        path = str(con.get("path") or "")
        rows.append(
            {
                "time": str(ev.get("time") or ""),
                "unixnano": int(ev.get("unixnano") or 0),
                "app": path,
                "name": Path(path).name or "Unknown app",
                "to": str(con.get("dst_host") or con.get("dst_ip") or ""),
                "port": int(con.get("dst_port") or 0),
                "proto": str(con.get("protocol") or ""),
                "rule": str(rule.get("name") or ""),
            }
        )
    return rows


def merge_blocked(new: list[dict[str, Any]], cache: Path | None = None) -> list[dict[str, Any]]:
    """Newest first, one row per (app, destination, port), kept between reads."""
    cache = cache or blocked_cache()
    try:
        old = json.loads(cache.read_text(encoding="utf-8"))
        old = old if isinstance(old, list) else []
    except (OSError, ValueError):
        old = []
    seen: dict[tuple[str, str, int], dict[str, Any]] = {}
    for row in sorted([*new, *old], key=lambda r: -int(r.get("unixnano") or 0)):
        key = (str(row.get("app")), str(row.get("to")), int(row.get("port") or 0))
        if key in seen:
            seen[key]["count"] = int(seen[key].get("count") or 1) + int(row.get("count") or 1)
        else:
            seen[key] = {**row, "count": int(row.get("count") or 1)}
    rows = list(seen.values())[:KEEP_BLOCKED]
    if new:
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache.with_suffix(".tmp")
            tmp.write_text(json.dumps(rows), encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.replace(cache)
        except OSError:
            pass
    return rows


def _rule_rows(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rules:
        name = str(r.get("name") or "")
        out.append(
            {
                "name": name,
                "enabled": bool(r.get("enabled")),
                "action": "block" if r.get("action") in DENY else "allow",
                "app": sr.rule_app(r),
                "label": sr.rule_label(r),
                "about": sr.rule_about(r),
                "target": sr.rule_target(r),
                "ours": name.startswith(sr.PREFIX) or name == sr.CATCH_ALL,
                "first": bool(r.get("precedence")),
                "temporary": str(r.get("duration") or "always") != "always",
            }
        )
    return sorted(out, key=lambda row: (not row["ours"], row["name"].lower()))


def essentials(
    rules: list[dict[str, Any]] | None, blocking: bool, blocked: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Each essential: ok (allowed), risk (would be blocked), blocked (was blocked) or absent."""
    rows = []
    on = [r for r in rules or [] if r.get("enabled")]
    for eid, item in sr.ESSENTIALS.items():
        here = any(Path(p).exists() for p in item["found"])
        ours = any(str(r.get("name", "")).startswith(f"{sr.PREFIX}allow-{eid}") for r in on)
        denied = [
            b for b in blocked if b.get("app") and sr.matches({"operator": _re(item)}, b["app"])
        ]
        if rules is None:
            state, words = "unknown", "Can't tell until oysterAV can read OpenSnitch's rules."
        elif denied and not ours:
            state, words = "blocked", f"{denied[0]['name']} was blocked recently."
        elif ours:
            state, words = "ok", "Allowed by oysterAV's rule."
        elif not blocking:
            state, words = "ok", "Allowed: OpenSnitch only blocks what a rule names."
        else:
            state, words = "risk", "Would be blocked: no rule allows it."
        rows.append(
            {
                "id": eid,
                "label": item["label"],
                "why": item["why"],
                "installed": here,
                "state": state,
                "words": words,
            }
        )
    return rows


def _re(item: dict[str, Any]) -> dict[str, Any]:
    return {"operand": "process.path", "type": "regexp", "data": item["path"]}


def snitch_overview(*, do_peek: bool = True) -> dict[str, Any]:
    """Everything the page's "Apps going online" card shows."""
    installed = bool(shutil.which("opensnitchd")) or Path("/usr/bin/opensnitchd").exists()
    cfg = read_config()
    active = installed and _systemctl("is-active") == "active"
    enabled = installed and _systemctl("is-enabled") == "enabled"
    view: dict[str, Any] = {
        "installed": installed,
        "active": active,
        "enabled": enabled,
        "default_action": str(cfg.get("DefaultAction") or "allow"),
        "version": "",
        "read": {"ok": False, "code": "off", "message": ""},
        "rules": [],
        "blocked": merge_blocked([]),
        "counts": {},
        "mode": "off",
        "warnings": [],
    }
    raw_rules: list[dict[str, Any]] | None = None
    if active and do_peek:
        try:
            got = peek(str((cfg.get("Server") or {}).get("Address") or ""))
            raw_rules = got["config"]["rules"]
            stats = got.get("stats") or {}
            view["version"] = str(stats.get("version") or "")
            view["counts"] = {k: stats.get(k, 0) for k in ("connections", "uptime")}
            view["blocked"] = merge_blocked(_blocked_rows(stats))
            view["read"] = {"ok": True, "code": "ok", "message": ""}
        except PeekError as exc:
            view["read"] = {"ok": False, "code": exc.code, "message": str(exc)}
    blocking = any(r.get("name") == sr.CATCH_ALL and r.get("enabled") for r in raw_rules or [])
    if active:
        view["mode"] = "block" if blocking or view["default_action"] in DENY else "watch"
    view["rules"] = _rule_rows(raw_rules or [])
    view["essentials"] = essentials(raw_rules, view["mode"] == "block", view["blocked"])
    if view["default_action"] in DENY:
        view["warnings"].append(
            "OpenSnitch blocks by default (DefaultAction). That also stops traffic with no app "
            "behind it, like a WireGuard VPN, and blocked connections aren't listed. "
            '"Block apps I haven\'t allowed" does the same job safely.'
        )
    if installed and active and not enabled:
        view["warnings"].append("OpenSnitch is running but won't start again after a restart.")
    return view
