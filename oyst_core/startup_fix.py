"""Switch a start-up item of yours off, and back on.

Only items in your own folders (autostart entries and user services) can be switched off
here; nothing is deleted. The file moves to ``~/.local/share/oysterav/startup-off/<id>/``
with a note of where it came from, a user service is stopped and disabled first, and
``restore`` puts everything back. System items need an administrator and are only reported.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from oyst_core.config_io import data_dir
from oyst_core.plan import change, plan_doc, refused
from oyst_core.startup_items import Item, snapshot

_ID = re.compile(r"^[0-9a-f]{12}$")


def off_dir() -> Path:
    path = data_dir() / "startup-off"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def find(item_id: str, items: list[Item] | None = None) -> Item | None:
    for item in items if items is not None else snapshot():
        if item.id == item_id:
            return item
    return None


def _systemctl(*args: str) -> None:
    tool = shutil.which("systemctl")
    if tool:
        subprocess.run(  # noqa: S603 - fixed argv
            [tool, "--user", *args], capture_output=True, text=True, timeout=30, check=False
        )


def plan(item_id: str, items: list[Item] | None = None) -> dict[str, Any]:
    item = find(item_id, items)
    if item is None:
        return {"ok": False, **refused("No such start-up item (any more).")}
    if not item.can_disable:
        why = f"{item.source} belongs to the system; remove it as an administrator."
        return {"ok": False, **refused(why)}
    changes = [
        change(item.source, group="Moved aside (kept, can be put back)", reversible=True),
        change(item.command, group="No longer starts on its own"),
    ]
    return {"ok": True, **plan_doc(f"Switch off {item.name} ({item.kind})", changes)}


def disable(item_id: str, items: list[Item] | None = None) -> dict[str, Any]:
    doc = plan(item_id, items)
    if not doc["ok"]:
        return doc
    item = find(item_id, items)
    assert item is not None
    src = Path(item.source)
    if item.kind == "user service":
        unit = src.parent.name.removesuffix(".d") if src.suffix == ".conf" else src.name
        _systemctl("disable", "--now", unit)
    dest = off_dir() / item.id
    dest.mkdir(mode=0o700, exist_ok=True)
    note = {"source": str(src), "kind": item.kind, "name": item.name, "command": item.command}
    (dest / "item.json").write_text(json.dumps(note, indent=1), encoding="utf-8")
    shutil.move(str(src), dest / src.name)
    if item.kind == "user service":
        _systemctl("daemon-reload")
    return {"ok": True, "message": f"{item.name} no longer starts on its own.", "id": item.id}


def disabled() -> list[dict[str, Any]]:
    out = []
    for note in sorted(off_dir().glob("*/item.json")):
        try:
            data = json.loads(note.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({"id": note.parent.name, **data})
    return out


def restore_plan(item_id: str) -> dict[str, Any]:
    """What ``restore`` would put back (for the uQ page's confirmation)."""
    for item in disabled():
        if item["id"] == item_id and _ID.fullmatch(item_id):
            name = item.get("name", item_id)
            moved = change(str(item.get("source", "?")), group="Moved back", reversible=True)
            return plan_doc(f"Put {name} back so it starts on its own again", [moved])
    return refused("Nothing to put back under that id.")


def restore(item_id: str) -> dict[str, Any]:
    if not _ID.fullmatch(item_id):
        return {"ok": False, "message": "Not a check-up id."}
    folder = off_dir() / item_id
    try:
        note = json.loads((folder / "item.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ok": False, "message": "Nothing to restore under that id."}
    src = Path(note["source"])
    if src.exists():
        return {"ok": False, "message": f"{src} exists again; leaving both alone."}
    src.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(folder / src.name), src)
    shutil.rmtree(folder, ignore_errors=True)
    if note.get("kind") == "user service":
        _systemctl("daemon-reload")
    return {
        "ok": True,
        "message": f"{note.get('name', src.name)} is back (start it again if needed).",
    }


__all__ = ["disable", "disabled", "find", "plan", "restore", "restore_plan"]
