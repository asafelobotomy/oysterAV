"""Hand a pinned runtime download to Hauler, uQ's download manager, when it takes app downloads.

``hauler fetch <url> --to FILE --from oysterav --json --checksum sha256:<pin>`` downloads in
Hauler (listed as from oysterAV, with its resume and speed limits) and moves the file to FILE.
Exit 2, also what a Hauler older than 0.3 answers, means "not taken": oysterAV downloads it
itself. Not as root unless OYSTERAV_HAULER says so: Hauler is a per-user service.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

ENV = "OYSTERAV_HAULER"
NOT_TAKEN = None


def _program() -> str | None:
    named = os.environ.get(ENV)
    if named is not None:
        return named or None
    if os.geteuid() == 0:
        return None
    return shutil.which("hauler")


def fetch(
    url: str,
    dest: Path,
    sha256: str,
    on_bytes: Callable[[int, int], None] | None = None,
    program: str | None = None,
) -> bool | None:
    """Offer the download to Hauler. True: the file is at ``dest`` (checksum matched in Hauler).

    None: not taken, download it yourself. Raises OSError when Hauler failed or it was removed
    there.
    """
    prog = program or _program()
    if not prog:
        return NOT_TAKEN
    cmd = [prog, "fetch", url, "--to", str(dest), "--from", "oysterav", "--json"]
    cmd += ["--checksum", f"sha256:{sha256}"]
    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except OSError:
        return NOT_TAKEN
    error = ""
    assert proc.stdout is not None
    for line in proc.stdout:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("event") == "progress" and on_bytes is not None:
            on_bytes(int(event.get("received") or 0), int(event.get("size") or 0))
        elif event.get("event") == "failed":
            error = str(event.get("error") or "")
    code = proc.wait()
    if code == 0:
        return True
    if code == 1:
        msg = f"Hauler couldn't download {dest.name}: {error or 'it failed'}"
        raise OSError(msg)
    if code == 3:
        msg = f"download of {dest.name} was removed in Hauler"
        raise OSError(msg)
    return NOT_TAKEN
