"""oyst-helper net-fix snitch-...: OpenSnitch changes from the Security page (runs as root).

One argument names the change: ``snitch-on|off``, ``snitch-mode-watch|block``,
``snitch-essentials``, ``snitch-app-allow|block:/full/path`` and
``snitch-rule-on|off|delete:NAME``. Rules are OpenSnitch's own JSON files in
/etc/opensnitchd/rules (0600, root); the daemon notices the change and reloads them itself.
A rule is only ever changed by its file name, never through a link, and app paths must be
an existing file.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core import snitch_rules as sr
from oyst_core.privileged.safe_write import write_text_nofollow

Result = tuple[str, int, str]
Runner = Callable[[list[str]], tuple[int, str]]
CHANGE_RE = re.compile(
    r"^snitch-(on|off|mode-watch|mode-block|essentials|"
    r"app-(allow|block):/[^\x00-\x1f\x7f]{1,300}|rule-(on|off|delete):[^/\x00-\x1f\x7f]{1,120})$"
)


def is_snitch(change: str) -> bool:
    return bool(CHANGE_RE.match(change))


def _rule_file(name: str, rules_dir: Path) -> Path:
    if not sr.NAME_RE.match(name):
        raise ValueError(f"not a rule name: {name!r}")
    return rules_dir / f"{name}.json"


def _load(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"no rule file {path.name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} isn't a rule")
    return data


def _commit(path: Path, rule: dict[str, Any]) -> None:
    """Write a rule atomically, then append one newline in place.

    OpenSnitch reloads a rule file only on a write event (fsnotify Write), and a file renamed
    into place gives none, so the final newline is what makes the daemon pick the rule up.
    """
    write_text_nofollow(path, json.dumps(rule, indent=2) + "\n", mode=0o600)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.write(fd, b"\n")
    finally:
        os.close(fd)


def _save(rule: dict[str, Any], rules_dir: Path) -> Result:
    path = _rule_file(str(rule["name"]), rules_dir)
    _commit(path, rule)
    return (f"Write rule {rule['name']}", 0, "")


def _drop(name: str, rules_dir: Path) -> Result:
    path = _rule_file(name, rules_dir)
    if path.is_symlink() or not path.exists():
        return (f"Remove rule {name}", 0, "")
    path.unlink()
    return (f"Remove rule {name}", 0, "")


def others_to_put_first(rules_dir: Path) -> list[str]:
    """Enabled allow rules that aren't oysterAV's and would lose to the catch-all."""
    names = []
    for path in sorted(rules_dir.glob("*.json")):
        try:
            rule = _load(path)
        except (OSError, ValueError):
            continue
        name = str(rule.get("name") or path.stem)
        if name.startswith(sr.PREFIX) or name == sr.CATCH_ALL:
            continue
        if rule.get("enabled") and rule.get("action") == "allow" and not rule.get("precedence"):
            names.append(name)
    return names


def _essentials(rules_dir: Path) -> list[Result]:
    return [_save(rule, rules_dir) for eid in sr.ESSENTIALS for rule in sr.essential_rules(eid)]


def _mode_block(rules_dir: Path) -> list[Result]:
    out = _essentials(rules_dir)
    for name in others_to_put_first(rules_dir):
        path = _rule_file(name, rules_dir)
        rule = _load(path)
        rule["precedence"] = True
        rule["updated"] = sr.now()
        _commit(path, rule)
        out.append((f"Let rule {name} decide before the catch-all", 0, ""))
    out.append(_save(sr.catch_all(), rules_dir))
    return out


def _app(action: str, path: str, rules_dir: Path) -> list[Result]:
    real = Path(path)
    if not real.is_absolute() or not real.is_file():
        raise ValueError(f"{path} isn't an app on this computer")
    other = "block" if action == "allow" else "allow"
    rule = sr.app_rule(action, path)
    return [_drop(f"{sr.PREFIX}{other}-{sr.slug(path)}", rules_dir), _save(rule, rules_dir)]


def _rule(verb: str, name: str, rules_dir: Path) -> list[Result]:
    if verb == "delete":
        path = _rule_file(name, rules_dir)
        _load(path)
        return [_drop(name, rules_dir)]
    path = _rule_file(name, rules_dir)
    rule = _load(path)
    rule["enabled"] = verb == "on"
    rule["updated"] = sr.now()
    _commit(path, rule)
    return [(f"Turn rule {name} {verb}", 0, "")]


def run_snitch(change: str, run: Runner, rules_dir: Path = sr.RULES_DIR) -> list[Result]:
    """Apply one change; each step is (label, exit code, output)."""
    if not is_snitch(change):
        raise ValueError(f"unknown OpenSnitch change {change!r}")
    what = change[len("snitch-") :]
    if what in ("on", "off"):
        verb = ["enable", "--now"] if what == "on" else ["disable", "--now"]
        return [(f"Turn OpenSnitch {what}", *run(["systemctl", *verb, "opensnitchd"]))]
    rules_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if what == "essentials":
        return _essentials(rules_dir)
    if what == "mode-block":
        return _mode_block(rules_dir)
    if what == "mode-watch":
        return [_drop(sr.CATCH_ALL, rules_dir)]
    head, _, arg = what.partition(":")
    if head.startswith("app-"):
        return _app(head[4:], os.path.normpath(arg), rules_dir)
    return _rule(head[5:], arg, rules_dir)
