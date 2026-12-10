"""oyst-helper net-fix for the newer privacy fixes (runs as root): ``netid-on|off``,
``announce-off|on`` and the browser packs ``browser-dns-on|off``, ``browser-privacy-on|off``.

Like the older fixes, the caller names only the fix: every file, key and unit comes from this
install, every file carries oysterAV's mark, and undo removes only marked files.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from oyst_core import browser_privacy as bp
from oyst_core import net_identity as nid
from oyst_core import net_quiet as nq
from oyst_core import webrtc_policy as wr
from oyst_core.privileged.safe_write import write_text_nofollow

Result = tuple[str, int, str]
Runner = Callable[[list[str]], tuple[int, str]]
FIXES = nid.FIXES + nq.FIXES + bp.FIXES


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _remove_ours(path: Path, mark: str) -> bool:
    if path.is_symlink() or not path.is_file() or not _read(path).startswith(mark):
        return False
    path.unlink()
    return True


def _netid(fix: str, run: Runner) -> list[Result]:
    if fix == "netid-on":
        nid.DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_text_nofollow(nid.DROPIN, nid.dropin_text(), mode=0o644)
        out: list[Result] = [("Write oysterAV's NetworkManager settings", 0, "")]
    else:
        removed = _remove_ours(nid.DROPIN, nid.HEADER)
        out = [("Remove oysterAV's NetworkManager settings", 0, "" if removed else "none")]
    return [
        *out,
        ("Reload NetworkManager's settings", *run(["nmcli", "general", "reload", "conf"])),
    ]


def _active(unit: str, run: Runner) -> bool:
    rc, out = run(["systemctl", "is-enabled", unit])
    return rc == 0 and out.strip() in ("enabled", "enabled-runtime", "static", "indirect")


def _announce(fix: str, run: Runner) -> list[Result]:
    out: list[Result] = []
    if fix == "announce-off":
        was_on = any(_active(u, run) for u in nq.AVAHI_UNITS)
        nq.DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_text_nofollow(nq.DROPIN, nq.dropin_text(avahi_was_on=was_on), mode=0o644)
        out.append(("Turn mDNS and LLMNR off", 0, ""))
        if was_on:
            out.append(("Stop Avahi", *run(["systemctl", "disable", "--now", *nq.AVAHI_UNITS])))
    else:
        text = _read(nq.DROPIN)
        if not _remove_ours(nq.DROPIN, nq.HEADER):
            return [("Remove oysterAV's setting", 0, "none")]
        out.append(("Remove oysterAV's setting", 0, ""))
        if nq.avahi_was_on(text):
            out.append(
                ("Start Avahi again", *run(["systemctl", "enable", "--now", *nq.AVAHI_UNITS]))
            )
    return [*out, ("Restart systemd-resolved", *run(["systemctl", "restart", "systemd-resolved"]))]


def _browser(fix: str) -> list[Result]:
    pack, on = bp.pack_of(fix)
    out: list[Result] = []
    ff = wr.FIREFOX_POLICIES
    if on or ff.is_file():
        try:
            text = bp.firefox_merge(_read(ff), pack, on=on)
            if on:
                ff.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_text_nofollow(ff, text, mode=0o644, preserve_mode=True)
            out.append(("Firefox policy", 0, ""))
        except (OSError, ValueError) as exc:
            out.append(("Firefox policy", 2, str(exc)))
    for folder in wr.CHROMIUM_DIRS:
        path = folder / bp.chromium_file(pack)
        if on and folder.parent.parent.is_dir():  # the browser's /etc folder exists
            folder.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_text_nofollow(path, bp.chromium_text(pack), mode=0o644)
            out.append((f"Policy in {folder}", 0, ""))
        elif not on and path.is_file() and not path.is_symlink():
            path.unlink()
            out.append((f"Removed {path}", 0, ""))
    return out


def run_more_fix(fix: str, run: Runner) -> list[Result]:
    if fix in nid.FIXES:
        return _netid(fix, run)
    if fix in nq.FIXES:
        return _announce(fix, run)
    if fix in bp.FIXES:
        return _browser(fix)
    return [("Unknown fix", 2, fix)]


__all__ = ["FIXES", "run_more_fix"]
