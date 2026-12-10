"""0.19.0 setup checks: disk encryption, idle lock, accounts, SSH, microcode, firmware,
rare modules, crash dumps and the SysRq bitmask."""

from __future__ import annotations

from pathlib import Path

from oyst_core import hardening_extra as extra
from oyst_core import hardening_platform as plat
from oyst_core import hardening_setup as setup
from oyst_core.hardening_rules import SYSCTL_RULES


def _put(root: Path, rel: str, text: str = "") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_plain_disk_warns_and_lvm_on_luks_is_ok(tmp_path: Path) -> None:
    _put(tmp_path, "proc/self/mounts", "/dev/nvme0n1p2 / ext4 rw 0 0\n")
    _put(tmp_path, "dev/nvme0n1p2")
    assert setup.check_disk_encryption(tmp_path).state == "warn"
    _put(tmp_path, "proc/self/mounts", "/dev/dm-1 / ext4 rw 0 0\n/dev/dm-1 /home ext4 rw 0 0\n")
    _put(tmp_path, "dev/dm-1")
    _put(tmp_path, "sys/class/block/dm-1/dm/uuid", "LVM-xyz")
    _put(tmp_path, "sys/class/block/dm-1/slaves/dm-0")
    _put(tmp_path, "sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-abc")
    _put(tmp_path, "proc/swaps", "Filename Type\n/dev/sda3 partition 1 0 -2\n")
    _put(tmp_path, "dev/sda3")
    check = setup.check_disk_encryption(tmp_path)
    assert check.state == "info" and "swap" in check.detail


def test_idle_lock(tmp_path: Path) -> None:
    assert setup.check_idle_lock(tmp_path) is None
    state = _put(tmp_path, ".local/state/uq/state.toml", "[idle]\nlock = 0\n")
    assert setup.check_idle_lock(tmp_path).state == "warn"  # type: ignore[union-attr]
    state.write_text("[idle]\nlock = 3600\n")
    assert setup.check_idle_lock(tmp_path).state == "info"  # type: ignore[union-attr]
    state.write_text("[bar]\nx = 1\n")
    assert setup.check_idle_lock(tmp_path).state == "ok"  # type: ignore[union-attr]


def test_accounts(tmp_path: Path) -> None:
    _put(tmp_path, "etc/group", "docker:x:970:me,other\nwheel:x:998:me\n")
    _put(tmp_path, "etc/passwd", "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\n")
    _put(tmp_path, "etc/lightdm/lightdm.conf", "[Seat:*]\n#autologin-user=\n")
    ids = {c.id: c.state for c in setup.check_accounts(tmp_path, "me")}
    assert ids == {"docker_group": "warn", "uid0": "warn"}
    _put(
        tmp_path,
        "etc/systemd/system/getty@tty1.service.d/autologin.conf",
        "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin me %I\n",
    )
    assert setup.autologin(tmp_path).endswith("autologin.conf")


def test_ssh(tmp_path: Path) -> None:
    assert plat.check_ssh(tmp_path) is None
    _put(tmp_path, "run/sshd.pid", "7")
    (tmp_path / "proc/7").mkdir(parents=True)
    _put(
        tmp_path,
        "etc/ssh/sshd_config",
        "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n",
    )
    _put(tmp_path, "etc/ssh/sshd_config.d/10-keys.conf", "PasswordAuthentication no\n")
    assert plat.check_ssh(tmp_path).state == "ok"  # type: ignore[union-attr]
    _put(tmp_path, "etc/ssh/sshd_config.d/10-keys.conf", "PermitRootLogin yes\n")
    check = plat.check_ssh(tmp_path)
    assert check is not None and check.state == "warn" and "root" in check.detail


def test_microcode_firmware_modules_coredumps(tmp_path: Path) -> None:
    _put(tmp_path, "proc/cpuinfo", "vendor_id\t: AuthenticAMD\n")
    (tmp_path / "var/lib/pacman/local").mkdir(parents=True)
    assert plat.check_microcode(tmp_path).state == "warn"  # type: ignore[union-attr]
    (tmp_path / "var/lib/pacman/local/amd-ucode-20261201-1").mkdir()
    assert plat.check_microcode(tmp_path).state == "ok"  # type: ignore[union-attr]
    assert plat.check_firmware(tmp_path).state == "info"
    _put(tmp_path, "etc/modprobe.d/x.conf", "blacklist dccp\ninstall sctp /bin/true\n")
    assert "dccp" not in extra.open_modules(tmp_path)
    assert plat.check_modules(tmp_path).state == "info"
    _put(tmp_path, "var/lib/systemd/coredump/core.x.zst", "x" * 10)
    check = plat.check_coredumps(tmp_path)
    assert check.state == "info" and "1 are kept" in check.detail
    _put(tmp_path, "etc/systemd/coredump.conf.d/z.conf", "[Coredump]\nStorage=none\n")
    assert plat.check_coredumps(tmp_path).state == "ok"


def test_sysrq_is_a_bitmask() -> None:
    sysrq = next(r for r in SYSCTL_RULES if r.key == "kernel.sysrq")
    assert not sysrq.good(1) and sysrq.good(0) and sysrq.good(176) and sysrq.good(16)
    assert not sysrq.good(438)  # Arch/systemd default: includes memory dumps and kill-all
    assert sysrq.safe_value(1) == 176 and sysrq.safe_value(438) == 438 & 176
