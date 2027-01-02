"""Check a quarantined file against today's signatures before it is restored.

Signatures change: a false positive is often fixed within days, and a real
threat stays detected. The file is opened into a private folder inside the
vault (0700, the copy 0600 and never executable), scanned once, and removed
again whatever happens.

As root the scanner never runs as root. The file's bytes come from whoever made
the file, and a virus scanner is a large parser: a flaw in it must not hand them
the machine. So root asks the system's clamd when it is running (its own
unprivileged account, signatures already loaded: an answer in a moment), and
otherwise runs clamscan as the ``clamav`` account, reading the copy from an
already open handle instead of being let into the vault.
"""

from __future__ import annotations

import contextlib
import os
import pwd
import subprocess
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

RESCAN_DIR = ".rescan"
RESCAN_TIMEOUT_SEC = 300


def _clamscan_argv(target: Path) -> list[str] | None:
    from oyst_core.packs.base import resolve_pack_binary
    from oyst_core.runtime.bundles.clamav import clamscan_database_args

    bin_path, _source = resolve_pack_binary("clamav", "clamscan")
    if not bin_path:
        return None
    return [bin_path, "--no-summary", "--stdout", *clamscan_database_args(), str(target)]


def _unprivileged() -> tuple[int, int] | None:
    """(uid, gid) root's clamscan drops to: the scanner's own account, else nobody."""
    for name in ("clamav", "clamscan", "nobody"):
        try:
            who = pwd.getpwnam(name)
        except KeyError:
            continue
        if who.pw_uid != 0:
            return who.pw_uid, who.pw_gid
    return None


def _clamd_argv() -> list[str] | None:
    """Ask the system's running clamd (root only); None when there is none to ask."""
    from oyst_core.packs.base import resolve_pack_binary
    from oyst_core.packs.clamd_client import discover_endpoint

    try:
        endpoint = discover_endpoint()
        binary, _source = resolve_pack_binary("clamav", "clamdscan")
        if not binary or endpoint.conf is None or not endpoint.local_socket:
            return None
        if not Path(endpoint.local_socket).is_socket():
            return None
    except (OSError, ValueError):
        return None
    # --fdpass hands clamd the open copy: clamdscan itself never reads a byte of it.
    return [binary, f"--config-file={endpoint.conf}", "--no-summary", "--stdout", "--fdpass", "-"]


def _as_root_argv(argv: list[str], target: Path) -> tuple[list[str], dict[str, Any]] | None:
    """clamscan's argv and Popen options for root: stdin instead of a path, never uid 0."""
    drop = _unprivileged()
    if drop is None:
        return None
    kept = []
    for arg in argv[:-1] if argv[-1] == str(target) else argv:
        if arg.startswith("--database="):
            # Only a signature folder that account can read; else ClamAV's own default.
            try:
                mode = Path(arg.split("=", 1)[1]).stat().st_mode
            except OSError:
                continue
            if mode & 0o005 != 0o005:
                continue
        kept.append(arg)
    options = {"user": drop[0], "group": drop[1], "extra_groups": [], "cwd": "/"}
    return [*kept, "-"], options


def _threat_from(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.rstrip().endswith(" FOUND") and ": " in line:
            return line.rsplit(": ", 1)[1].removesuffix(" FOUND").strip()
    return "unknown threat"


def rescan_chunks(vault_dir: Path, chunks: Iterable[bytes]) -> dict[str, Any]:
    """Scan plaintext ``chunks``. Returns {checked, threat, note}.

    ``checked`` is False when no scanner could give an answer; the caller
    decides whether an unchecked restore may go ahead.
    """
    folder = vault_dir / RESCAN_DIR
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    target = folder / f"{uuid.uuid4().hex}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        try:
            for chunk in chunks:
                view = memoryview(chunk)
                while view:
                    view = view[os.write(fd, view) :]
        finally:
            os.close(fd)
        from oyst_core.quarantine_rescan_warm import ask

        if (answer := ask(target)) is not None:
            return answer
        argv = _clamscan_argv(target)
        if argv is None:
            return {"checked": False, "threat": "", "note": "ClamAV is not installed"}
        attempts: list[tuple[list[str], dict[str, Any]]] = [(argv, {})]
        if os.geteuid() == 0:
            dropped = _as_root_argv(argv, target)
            if dropped is None:
                return {"checked": False, "threat": "", "note": "no account to run the scanner as"}
            attempts = [dropped]
            if (daemon := _clamd_argv()) is not None:
                attempts.insert(0, (daemon, {}))
        done = None
        for index, (command, options) in enumerate(attempts):
            try:
                with open(target, "rb") as copy:
                    done = subprocess.run(  # noqa: S603 - fixed argv, resolved binary
                        command,
                        stdin=copy,
                        capture_output=True,
                        text=True,
                        timeout=RESCAN_TIMEOUT_SEC,
                        check=False,
                        **options,
                    )
            except (OSError, subprocess.TimeoutExpired) as exc:
                if index + 1 < len(attempts):
                    continue
                return {"checked": False, "threat": "", "note": f"the check did not finish: {exc}"}
            if done.returncode in (0, 1):
                break  # an answer; anything else: try the next scanner
        if done is None:
            return {"checked": False, "threat": "", "note": "no scanner could be started"}
        if done.returncode == 0:
            return {"checked": True, "threat": "", "note": "clean with today's signatures"}
        if done.returncode == 1:
            return {"checked": True, "threat": _threat_from(done.stdout), "note": "still detected"}
        detail = (done.stderr or done.stdout).strip().splitlines()
        return {
            "checked": False,
            "threat": "",
            "note": (detail[-1] if detail else f"clamscan exit {done.returncode}")[:200],
        }
    finally:
        with contextlib.suppress(OSError):
            target.unlink()
        with contextlib.suppress(OSError):
            folder.rmdir()
