"""System hardening checks beyond kernel settings: how this computer is set up.

Disk encryption, the idle lock, accounts and admin rights, the SSH server, CPU microcode,
firmware updates, rarely used kernel modules and kept core dumps. Like ``oyst_core.hardening``
these read world-readable files only and run no programs, so they cost a few milliseconds.
Checks that need root (empty passwords, sudo rules) run in the weekly integrity sweep instead.
"""

from __future__ import annotations

import os
import pwd
import tomllib
from pathlib import Path

from oyst_core.hardening import Check, _read

SETUP = "Setup"
GUIDE_LUKS = "https://wiki.archlinux.org/title/Dm-crypt/Encrypting_an_entire_system"


def _mounts(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (_read(root / "proc/self/mounts") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out[parts[1]] = parts[0]
    return out


def _block_name(root: Path, device: str) -> str | None:
    if not device.startswith("/dev/"):
        return None
    path = root / device.lstrip("/")
    try:
        return path.resolve().name if path.exists() else Path(device).name
    except OSError:
        return Path(device).name


def _encrypted(root: Path, name: str, depth: int = 0) -> bool:
    """dm-crypt itself, or anything stacked on it (LVM on LUKS)."""
    block = root / "sys/class/block" / name
    uuid = _read(block / "dm/uuid") or ""
    if uuid.startswith("CRYPT-"):
        return True
    if depth > 4:
        return False
    try:
        slaves = [p.name for p in (block / "slaves").iterdir()]
    except OSError:
        return False
    return bool(slaves) and all(_encrypted(root, s, depth + 1) for s in slaves)


def check_disk_encryption(root: Path) -> Check:
    mounts = _mounts(root)
    plain: list[str] = []
    for point in ("/", "/home"):
        device = mounts.get(point)
        if point == "/home" and device is None:
            continue
        name = _block_name(root, device or "")
        if name is None:
            continue  # tmpfs, overlay, network: nothing on a disk to steal
        if not _encrypted(root, name):
            plain.append(point)
    swaps = [ln.split()[0] for ln in (_read(root / "proc/swaps") or "").splitlines()[1:] if ln]
    open_swap = [
        s
        for s in swaps
        if (n := _block_name(root, s)) and not n.startswith("zram") and not _encrypted(root, n)
    ]
    if not mounts:
        return Check("disk", SETUP, "Disk encryption", "unknown", "Can't read the mounts here.")
    if plain:
        return Check(
            "disk",
            SETUP,
            "Disk encryption",
            "warn",
            f"{' and '.join(plain)} {'is' if len(plain) == 1 else 'are'} not encrypted: anyone "
            "with the computer or the disk can read every file, saved passwords included.",
            f"Encrypting needs a reinstall or a careful conversion: {GUIDE_LUKS}",
        )
    if open_swap:
        return Check(
            "disk",
            SETUP,
            "Disk encryption",
            "info",
            "Your files are encrypted, but swap isn't, and it can hold copies of memory.",
            "Use zram for swap, or put swap inside the encrypted disk.",
        )
    return Check("disk", SETUP, "Disk encryption", "ok", "The system and home are encrypted.")


def check_idle_lock(home: Path) -> Check | None:
    """uQ's own setting; other desktops aren't read (None: no row)."""
    try:
        doc = tomllib.loads((home / ".local/state/uq/state.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    raw = doc.get("idle")
    idle: dict = raw if isinstance(raw, dict) else {}
    lock = idle.get("lock", 300)
    fix = "uQ Settings > Power > Lock after"
    if lock == 0:
        return Check(
            "idle_lock",
            SETUP,
            "Screen locks when idle",
            "warn",
            "The screen never locks by itself, so anyone at the computer is signed in as you.",
            fix,
        )
    if isinstance(lock, int) and lock > 900:
        return Check(
            "idle_lock",
            SETUP,
            "Screen locks when idle",
            "info",
            f"It locks after {lock // 60} minutes; 5 to 15 is usual.",
            fix,
        )
    return Check("idle_lock", SETUP, "Screen locks when idle", "ok", f"After {lock // 60} min.")


def _members(root: Path, group: str) -> set[str]:
    for line in (_read(root / "etc/group") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] == group:
            return {m for m in parts[3].split(",") if m}
    return set()


def check_accounts(root: Path, user: str | None = None) -> list[Check]:
    user = user or pwd.getpwuid(os.getuid()).pw_name
    out: list[Check] = []
    if user in _members(root, "docker"):
        out.append(
            Check(
                "docker_group",
                SETUP,
                "Docker group",
                "warn",
                f"{user} is in the docker group, which is root without a password: any program "
                "you run can start a container that owns the whole system.",
                f"gpasswd -d {user} docker (use rootless Docker or Podman instead)",
            )
        )
    roots = [
        ln.split(":")[0]
        for ln in (_read(root / "etc/passwd") or "").splitlines()
        if ln.count(":") >= 3 and ln.split(":")[2] == "0" and not ln.startswith("root:")
    ]
    if roots:
        out.append(
            Check(
                "uid0",
                SETUP,
                "Only one root account",
                "warn",
                f"Accounts with root's id: {', '.join(roots)}. Attackers add these to come back.",
                "Remove the extra account (userdel) unless you made it on purpose.",
            )
        )
    login = autologin(root)
    if login:
        out.append(
            Check(
                "autologin",
                SETUP,
                "Sign-in needed at start",
                "info",
                f"{login} signs in without a password when the computer starts.",
                "Turn off automatic sign-in in that file.",
            )
        )
    return out


def autologin(root: Path) -> str:
    """Where automatic sign-in is set, or ''."""
    places = [
        *sorted((root / "etc/systemd/system").glob("getty@*.service.d/*.conf")),
        root / "etc/sddm.conf",
        *sorted((root / "etc/sddm.conf.d").glob("*.conf")),
        root / "etc/gdm/custom.conf",
        root / "etc/lightdm/lightdm.conf",
        root / "etc/greetd/config.toml",
    ]
    for path in places:
        text = "\n".join(
            ln for ln in (_read(path) or "").splitlines() if not ln.lstrip().startswith(("#", ";"))
        )
        low = text.lower()
        if (
            "--autologin" in text
            or "automaticloginenable=true" in low.replace(" ", "")
            or ("[autologin]" in low and "\nuser=" in low.replace(" ", "") + "\n")
            or "autologin-user=" in low.replace(" ", "")
            or "[initial_session]" in low
        ):
            return "/" + str(path.relative_to(root))
    return ""


__all__ = ["autologin", "check_accounts", "check_disk_encryption", "check_idle_lock"]
