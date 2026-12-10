"""Hardening checks for services and the platform: SSH server, microcode, firmware updates,
rarely used kernel modules and kept core dumps. Read-only, no programs run."""

from __future__ import annotations

from pathlib import Path

from oyst_core.hardening import Check, _read
from oyst_core.hardening_extra import coredump_storage, kept_dumps, open_modules
from oyst_core.hardening_services import _service_running

SETUP = "Setup"
KERNEL = "Boot and kernel"


def sshd_settings(root: Path) -> dict[str, str]:
    """sshd's first-value-wins settings from sshd_config and its Include'd drop-ins."""
    out: dict[str, str] = {}

    def read(path: Path, depth: int = 0) -> None:
        for line in (_read(path) or "").splitlines():
            words = line.split()
            if not words or words[0].startswith("#"):
                continue
            key = words[0].lower()
            if key == "match":
                return  # only the global part counts
            if key == "include" and depth < 3:
                for pattern in words[1:]:
                    base = Path(pattern) if pattern.startswith("/") else Path("/etc/ssh", pattern)
                    for inc in sorted(root.glob(str(base).lstrip("/"))):
                        read(inc, depth + 1)
                continue
            out.setdefault(key, " ".join(words[1:]).lower())

    read(root / "etc/ssh/sshd_config")
    return out


def check_ssh(root: Path) -> Check | None:
    running = _service_running(root, ("run/sshd.pid",), "sshd.service")
    if not running:
        return None  # no SSH server, nothing to check
    conf = sshd_settings(root)
    problems = []
    if conf.get("permitrootlogin", "prohibit-password") == "yes":
        problems.append("root can sign in with a password")
    if conf.get("passwordauthentication", "yes") != "no":
        problems.append("password sign-in is allowed, so it can be guessed")
    listen = conf.get("listenaddress", "")
    where = f"listening on {listen}" if listen else "listening on every network"
    if problems:
        return Check(
            "ssh",
            SETUP,
            "SSH server",
            "warn",
            f"The SSH server is on ({where}): " + "; ".join(problems) + ".",
            "In /etc/ssh/sshd_config.d/: PasswordAuthentication no, PermitRootLogin no, "
            "then restart sshd (keys only).",
        )
    return Check("ssh", SETUP, "SSH server", "ok", f"On, keys only ({where}).")


def check_microcode(root: Path) -> Check | None:
    cpuinfo = _read(root / "proc/cpuinfo") or ""
    vendor = next(
        (ln.split(":", 1)[1].strip() for ln in cpuinfo.splitlines() if ln.startswith("vendor_id")),
        "",
    )
    pkg = {"GenuineIntel": "intel-ucode", "AuthenticAMD": "amd-ucode"}.get(vendor)
    local = root / "var/lib/pacman/local"
    if pkg is None or not local.is_dir():
        return None
    if any(local.glob(f"{pkg}-[0-9]*")):
        return Check("microcode", KERNEL, "CPU microcode", "ok", f"{pkg} is installed.")
    return Check(
        "microcode",
        KERNEL,
        "CPU microcode",
        "warn",
        f"{pkg} isn't installed, so CPU security fixes from the maker aren't loaded at boot.",
        f"pacman -S {pkg}, then update the boot loader or UKI.",
    )


def check_firmware(root: Path) -> Check:
    if not (root / "usr/bin/fwupdmgr").exists():
        return Check(
            "firmware",
            KERNEL,
            "Firmware updates",
            "info",
            "fwupd isn't installed, so firmware security updates (BIOS, SSD, dock) aren't checked.",
            "pacman -S fwupd, then fwupdmgr refresh and fwupdmgr update.",
        )
    timer = "fwupd-refresh.timer"
    wants = ("etc/systemd/system", "usr/lib/systemd/system")
    enabled = any((root / d / "timers.target.wants" / timer).exists() for d in wants)
    if enabled:
        return Check("firmware", KERNEL, "Firmware updates", "ok", "fwupd checks for updates.")
    return Check(
        "firmware",
        KERNEL,
        "Firmware updates",
        "info",
        "fwupd is installed but doesn't check for updates by itself.",
        f"systemctl enable --now {timer}",
    )


def check_modules(root: Path) -> Check:
    left = open_modules(root)
    if not left:
        return Check("modules", KERNEL, "Rare kernel modules blocked", "ok", "All blocked.")
    return Check(
        "modules",
        KERNEL,
        "Rare kernel modules blocked",
        "info",
        f"{len(left)} rarely used modules can still load ({', '.join(left[:6])}…). Each is old "
        "network or bus code with a history of kernel holes.",
        "Harden blocks them (FireWire devices stop working).",
    )


def check_coredumps(root: Path) -> Check:
    if coredump_storage(root) == "none":
        return Check("coredumps", SETUP, "Crash dumps", "ok", "Crashes are logged without memory.")
    count, size = kept_dumps(root)
    kept = f" {count} are kept now ({size // 2**20} MiB)." if count else ""
    return Check(
        "coredumps",
        SETUP,
        "Crash dumps",
        "info",
        "A crashed program's memory is saved to disk, passwords and keys included." + kept,
        "Harden keeps the crash log but not the memory (Storage=none).",
    )


__all__ = ["check_coredumps", "check_firmware", "check_microcode", "check_modules", "check_ssh"]
