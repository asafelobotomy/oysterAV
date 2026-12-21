"""rkhunter warnings that packages explain are settled by the helper, and only those (0.27.0)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from oyst_core import finding_dev, finding_grade_system
from oyst_core.finding_grade import grade_findings
from oyst_core.models import Finding, FindingSeverity
from oyst_core.orchestrator_scan_concert import mark_settled
from oyst_core.packs import rkhunter_overlay
from oyst_core.packs.rkhunter import RKHunterPack
from oyst_core.privileged import helper_repair, rkhunter_settle

INFO = FindingSeverity.INFO
OWNED = {"/usr/bin/env": "coreutils", "/usr/bin/cat": "coreutils", "/usr/bin/sh": "bash"}


def changed(path: str) -> str:
    return f"Warning: The file properties have changed:\n         File: {path}\n"


def new(path: str) -> str:
    return (
        f"Warning: The file '{path}' exists on the system, but it is not present in the "
        "'rkhunter.dat' file.\n"
    )


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """env and sh match their packages, cat was altered; returns the rkhunter calls made."""
    monkeypatch.setattr(finding_grade_system, "_pacman", lambda: "/usr/bin/pacman")
    monkeypatch.setattr(
        finding_grade_system,
        "package_owners",
        lambda paths: {p: OWNED[p] for p in paths if p in OWNED},
    )
    monkeypatch.setattr(
        finding_grade_system,
        "altered_files",
        lambda pkgs: ({"/usr/bin/cat": "SHA256 checksum mismatch"}, set(pkgs)),
    )
    snapshot = tmp_path / "rkhunter.dat"
    snapshot.write_text(
        "Version:1\n" + "".join(f"File:0:{p}:aa:1:\n" for p in (*OWNED, "/usr/bin/odd"))
    )
    monkeypatch.setattr(rkhunter_settle, "SNAPSHOT", snapshot)
    overlay = tmp_path / "overlay.conf"
    monkeypatch.setattr(rkhunter_overlay, "OVERLAY_PATH", overlay)
    monkeypatch.setattr(rkhunter_settle, "resolve_trusted_argv", lambda argv: argv)
    calls: list[list[str]] = []

    def run(argv: list[str], **_kw: object) -> SimpleNamespace:
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rkhunter_settle.subprocess, "run", run)
    return calls


def test_only_verified_files_are_refreshed(host: list[list[str]]) -> None:
    out = changed("/usr/bin/env") + changed("/usr/bin/cat") + changed("/usr/bin/odd")
    done = rkhunter_settle.settle(out)
    assert host == [["rkhunter", "--nocolors", "--propupd", "/usr/bin/env"]]
    assert done.paths == ["/usr/bin/env"]
    by_path = {f.path: f for f in done.findings}
    assert by_path["/usr/bin/cat"].repair_package == "coreutils"
    assert by_path["/usr/bin/odd"].severity == FindingSeverity.MEDIUM


def test_nothing_is_refreshed_while_a_new_program_is_unexplained(host: list[list[str]]) -> None:
    done = rkhunter_settle.settle(changed("/usr/bin/env") + new("/usr/bin/odd"))
    assert host == [] and done.paths == [], "--propupd would add the new program too"
    rkhunter_settle.settle(changed("/usr/bin/env") + new("/usr/bin/sh"))
    assert len(host) == 1


def test_scripts_go_on_the_whitelist_and_leave_it_when_gone(
    host: list[list[str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    line = "Warning: The command '{}' has been replaced by a script: x\n"
    done = rkhunter_settle.settle(line.format("/usr/bin/sh") + line.format("/usr/bin/cat"))
    text = rkhunter_overlay.OVERLAY_PATH.read_text()
    assert "SCRIPTWHITELIST=/usr/bin/sh\n" in text and "/usr/bin/cat" not in text
    assert done.paths == ["/usr/bin/sh"] and host == []
    with rkhunter_overlay.OVERLAY_PATH.open("a") as handle:
        handle.write("SCRIPTWHITELIST=/usr/bin/no-such-script\nALLOW_SSH_PROT_V1=2\n")
    assert rkhunter_overlay.prune_overlay() == ["/usr/bin/no-such-script"]
    text = rkhunter_overlay.OVERLAY_PATH.read_text()
    assert "no-such" not in text and "ALLOW_SSH_PROT_V1=2" in text and "/usr/bin/sh" in text


def test_a_failed_refresh_is_said_and_settles_nothing(
    host: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rkhunter_settle, "refresh_snapshot", lambda paths: "locked")
    step = rkhunter_settle.settle_step(changed("/usr/bin/env"))
    assert step["ok"] is False and step["soft_fail"] and step["settled"] == []


def test_settled_findings_count_as_handled_but_never_a_suspicious_one() -> None:
    fine = Finding(pack="rkhunter", path="/usr/bin/env", threat_name="w", severity=INFO)
    bad = Finding(pack="rkhunter", path="/usr/bin/cat", threat_name="w")
    steps = [{"step": "rkhunter-settle", "ok": True, "settled": ["/usr/bin/env", "/usr/bin/cat"]}]
    mark_settled([fine, bad], steps)
    assert fine.resolved and not bad.resolved


def test_a_file_the_distribution_ships_is_a_false_alarm(
    host: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        finding_grade_system, "_run", lambda argv: "coreutils\n" if "-Qqn" in argv else ""
    )

    def hit(path: str, name: str) -> Finding:
        return Finding(pack="clamav", path=path, threat_name=name, severity=FindingSeverity.HIGH)

    found = [
        hit("/usr/bin/env", "PUA.Tool"),
        hit("/usr/bin/env", "Unix.Trojan.X-1"),
        hit("/usr/bin/cat", "Unix.Trojan.X-1"),  # altered
        hit("/usr/bin/sh", "Unix.Trojan.X-1"),  # not from a repository
    ]
    grade_findings(found)
    assert [f.severity.value for f in found] == ["info", "low", "high", "high"]


def test_shared_memory_of_installed_programs_is_explained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = "Warning: Suspicious file types found in /dev:\n/dev/shm/a: data\n/dev/shm/gone: data"
    monkeypatch.setattr(finding_dev.os.path, "lexists", lambda p: p == "/dev/shm/a")
    monkeypatch.setattr(finding_dev, "users_of", lambda files: {f: {"/usr/bin/env"} for f in files})
    monkeypatch.setattr(finding_grade_system, "package_owners", lambda exes: {e: "p" for e in exes})
    assert finding_dev.explain_dev(raw) == ["env"]
    assert finding_dev.explain_dev(raw + "\n/dev/shm/x: ELF 64-bit executable") is None
    assert finding_dev.explain_dev("Warning: nothing listed") is None
    monkeypatch.setattr(finding_dev, "users_of", lambda files: {})
    assert finding_dev.explain_dev(raw) is None, "nobody has it open"


def test_users_of_finds_the_program_holding_a_file(tmp_path: Path) -> None:
    held = tmp_path / "held"
    held.write_text("x")
    with held.open():
        users = finding_dev.users_of([str(held), str(tmp_path / "missing")])
    assert len(users[str(held)]) == 1


def test_group_membership_a_package_declares_is_a_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "libvirt.conf").write_text("m qemu kvm\n")
    monkeypatch.setattr(finding_grade_system, "SYSUSERS_DIRS", (tmp_path,))
    text = (
        "Warning: Changes found in the group file for group 'kvm':\n"
        "         User '{}' has been added to the group\n"
    )
    for user, grade in (("qemu", "info"), ("mallory", "low")):
        found = grade_findings(RKHunterPack().parse_findings(text.format(user)))
        assert found[0].severity.value == grade


@pytest.mark.parametrize(
    ("offered", "cached", "want"),
    [("2.0-1", False, "-S"), ("3.0-1", True, "-U"), ("3.0-1", False, "newer"), ("", False, "AUR")],
)
def test_a_repair_keeps_the_installed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, offered: str, cached: bool, want: str
) -> None:
    def pacman(*args: str, timeout: int = 0) -> tuple[int, str]:
        if args[0] == "-Q":
            return 0, "tool 2.0-1"
        return (0, offered) if offered else (1, "target not found")

    monkeypatch.setattr(helper_repair, "_pacman", pacman)
    monkeypatch.setattr(helper_repair, "CACHE", tmp_path)
    (tmp_path / "tool-extra-2.0-1-any.pkg.tar.zst").write_text("another package")
    if cached:
        (tmp_path / "tool-2.0-1-x86_64.pkg.tar.zst").write_text("")
        (tmp_path / "tool-2.0-1-x86_64.pkg.tar.zst.sig").write_text("")
    if want.startswith("-"):
        args = helper_repair.install_args("tool")
        assert args[0] == want
        assert cached is args[-1].endswith("tool-2.0-1-x86_64.pkg.tar.zst")
    else:
        with pytest.raises(ValueError, match=want):
            helper_repair.install_args("tool")


@pytest.mark.parametrize("name", ["", "--root=/x", "a b", "../x", "a;b"])
def test_a_repair_takes_only_package_names(name: str) -> None:
    assert helper_repair.reinstall_step(name)["ok"] is False


def test_a_repair_is_checked_against_the_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    states = [{"/usr/bin/cat": "SHA256 checksum mismatch", "/usr/share/man": "No such file"}] * 2
    monkeypatch.setattr(helper_repair, "altered_files", lambda names: (states.pop(0), set(names)))
    monkeypatch.setattr(helper_repair, "install_args", lambda name: ["-S", name])
    monkeypatch.setattr(helper_repair, "_pacman", lambda *a, timeout=0: (0, ""))
    monkeypatch.setattr(helper_repair, "snapshot_paths", lambda: {"/usr/bin/cat"})
    refreshed: list[list[str]] = []
    monkeypatch.setattr(helper_repair, "refresh_snapshot", lambda p: refreshed.append(p) or "")
    assert "still doesn't match" in helper_repair.reinstall_step("tool")["message"]
    states[:] = [{"/usr/bin/cat": "SHA256 checksum mismatch"}, {"/usr/share/man": "No such file"}]
    assert helper_repair.reinstall_step("tool")["ok"] is True
    assert refreshed == [["/usr/bin/cat"]]
