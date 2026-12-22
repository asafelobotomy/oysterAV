"""Single-auth first-run harden steps for oyst-helper (shared by setup-harden/concert)."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from typing import Any

from oyst_core.packs.rkhunter_disable_tests import apply_disable_tests_overlay
from oyst_core.privileged import helper_realtime
from oyst_core.privileged.helper_clamd import (
    _ensure_disable_cache,
    _ensure_system_wrapper,
    _ensure_virusevent,
    _parse_flag,
    _parse_multi,
    _validate_conf_path,
    _validate_wrapper_cmd,
)
from oyst_core.privileged.helper_clamd_unit import (
    ensure_fdpass_dropin,
    ensure_host_daily_signatures,
    restart_clam_stack,
    wait_for_clamd_ready,
)
from oyst_core.privileged.helper_fw_lifecycle import (
    apply_firewall_lifecycle_flags,
    ensure_firewall_as_root,
    select_firewall_as_root,
)
from oyst_core.privileged.helper_services import _build_systemctl_argv
from oyst_core.privileged.helper_validate import resolve_trusted_argv
from oyst_core.privileged.limits import CONTROL_S
from oyst_core.privileged.validators import validate_unit


def _secure_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("LANG", "LC_ALL", "TZ")}
    env["PATH"] = "/usr/bin:/usr/sbin:/bin:/sbin"
    env["HOME"] = "/root"
    return env


def _has_bool(argv: Sequence[str], name: str) -> bool:
    return f"--{name}" in argv


def _step(
    name: str,
    *,
    ok: bool,
    message: str = "",
    skipped: bool = False,
    soft_fail: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {"step": name, "ok": ok}
    if message:
        out["message"] = message
    if skipped:
        out["skipped"] = True
    if soft_fail and not ok and not skipped:
        out["soft_fail"] = True
    return out


def _run_cmd(cmd: list[str]) -> tuple[int, str]:
    resolved = resolve_trusted_argv(cmd)
    proc = subprocess.run(
        resolved,
        check=False,
        capture_output=True,
        text=True,
        env=_secure_env(),
        timeout=CONTROL_S,
    )
    detail = (proc.stderr or proc.stdout or "").strip()
    return proc.returncode, detail


def _skip_clam_not_ready(name: str) -> dict[str, Any]:
    return _step(name, ok=False, message="skipped: clamd not ready", soft_fail=True)


def collect_harden_steps(argv: Sequence[str]) -> list[dict[str, Any]]:
    """Apply harden flags as root; return step dicts (no JSON print)."""
    steps: list[dict[str, Any]] = []
    need_restart = False
    clamd_enable = _parse_flag(argv, "clamd-enable")
    fdpass_unit = _parse_flag(argv, "fdpass-unit")
    ve_conf = _parse_flag(argv, "ve-conf")
    ve_cmd = _parse_flag(argv, "ve-cmd")
    dc_conf = _parse_flag(argv, "dc-conf")
    rkh_raw = _parse_flag(argv, "rkh-tests")
    do_rkh = _has_bool(argv, "rkh") or rkh_raw is not None
    clamd_unit = _parse_flag(argv, "clamd-unit")
    clamonacc_unit = _parse_flag(argv, "clamonacc-unit")
    sockets = _parse_multi(argv, "socket") or None
    clamd_ok = False

    # Firewall install/select/ensure (select skips with-firewall inside lifecycle).
    steps.extend(apply_firewall_lifecycle_flags(argv))

    if clamd_enable:
        try:
            unit = validate_unit(clamd_enable)
            sig_msg = ensure_host_daily_signatures()
            rc, detail = _run_cmd(_build_systemctl_argv(["enable-now", unit]))
            msg = detail or ("ok" if rc == 0 else "failed")
            if sig_msg and sig_msg != "signatures present":
                msg = f"{sig_msg}; {msg}"
            if rc == 0:
                wait_for_clamd_ready(sockets=sockets)
                clamd_ok = True
            steps.append(
                _step(
                    "harden-clamd",
                    ok=rc == 0,
                    message=msg,
                    soft_fail=rc != 0,
                ),
            )
        except ValueError as exc:
            steps.append(_step("harden-clamd", ok=False, message=str(exc), soft_fail=True))
        except subprocess.TimeoutExpired:
            steps.append(
                _step(
                    "harden-clamd",
                    ok=False,
                    message="freshclam timed out downloading virus definitions",
                    soft_fail=True,
                ),
            )

    # Gate later Clam steps only when harden-clamd was attempted and failed (ORD-08).
    gate_clam = bool(clamd_enable) and not clamd_ok

    if fdpass_unit:
        if gate_clam:
            steps.append(_skip_clam_not_ready("harden-fdpass"))
        else:
            try:
                ensure_fdpass_dropin(fdpass_unit)
                steps.append(
                    _step(
                        "harden-fdpass",
                        ok=True,
                        message=f"fdpass ensured for {fdpass_unit}",
                    ),
                )
            except (OSError, ValueError) as exc:
                steps.append(
                    _step("harden-fdpass", ok=False, message=str(exc), soft_fail=True),
                )

    if ve_conf and ve_cmd:
        if gate_clam:
            steps.append(_skip_clam_not_ready("harden-virusevent"))
        else:
            try:
                conf = _validate_conf_path(ve_conf)
                _ensure_system_wrapper()
                cmd = _validate_wrapper_cmd(ve_cmd)
                _ensure_virusevent(conf, cmd)
                need_restart = True
                steps.append(
                    _step("harden-virusevent", ok=True, message="VirusEvent ensured"),
                )
            except (OSError, ValueError) as exc:
                steps.append(
                    _step("harden-virusevent", ok=False, message=str(exc), soft_fail=True),
                )

    if dc_conf:
        if gate_clam:
            steps.append(_skip_clam_not_ready("harden-disable-cache"))
        else:
            try:
                conf = _validate_conf_path(dc_conf)
                _ensure_disable_cache(conf)
                need_restart = True
                steps.append(
                    _step("harden-disable-cache", ok=True, message="DisableCache yes"),
                )
            except (OSError, ValueError) as exc:
                steps.append(
                    _step(
                        "harden-disable-cache",
                        ok=False,
                        message=str(exc),
                        soft_fail=True,
                    ),
                )

    realtime = helper_realtime.wanted(argv)
    if need_restart and not realtime:
        if gate_clam:
            steps.append(_skip_clam_not_ready("harden-restart-stack"))
        else:
            try:
                restart_clam_stack(clamd_unit, clamonacc_unit, sockets=sockets)
            except (OSError, ValueError) as exc:
                steps.append(
                    _step(
                        "harden-restart-stack",
                        ok=False,
                        message=str(exc),
                        soft_fail=True,
                    ),
                )

    if realtime:
        if gate_clam:
            steps.append(_skip_clam_not_ready("harden-realtime"))
        else:
            if need_restart:  # the clamd.conf edits above and the realtime block: one restart
                with contextlib.suppress(OSError, ValueError):
                    restart_clam_stack(clamd_unit, None, sockets=sockets)
            steps.append(helper_realtime.apply(argv, _run_cmd, _build_systemctl_argv))

    if _has_bool(argv, "checks-on"):
        steps.append(_enable_check_timers())

    if do_rkh:
        try:
            tests = [t for t in (rkh_raw or "").split(",") if t.strip()]
            result = apply_disable_tests_overlay(tests)
            steps.append(
                _step(
                    "harden-rkhunter-defaults",
                    ok=bool(result.get("ok")),
                    message=str(result.get("message") or "defaults overlay updated"),
                    soft_fail=not bool(result.get("ok")),
                ),
            )
        except (OSError, ValueError) as exc:
            steps.append(
                _step("harden-rkhunter-defaults", ok=False, message=str(exc), soft_fail=True),
            )

    return steps


def _enable_check_timers() -> dict[str, Any]:
    """systemctl enable --now for the rootkit and integrity timers. Fixed names, not taken from
    argv, so the generic ``systemctl`` allowlist (which could also disable them) stays as is."""
    failed = []
    for timer in ("oysterav-rootkit.timer", "oysterav-integrity.timer"):
        rc, out = _run_cmd(["systemctl", "enable", "--now", timer])
        if rc != 0:
            failed.append(f"{timer}: {out.strip()[:120]}")
    if failed:
        return _step("harden-checks", ok=False, message="; ".join(failed), soft_fail=True)
    return _step("harden-checks", ok=True, message="rootkit and integrity checks on")


def run_setup_harden(argv: Sequence[str]) -> int:
    """Apply prepared harden flags as root; print JSON ``{"steps": [...]}``."""
    steps: list[dict[str, Any]] = []
    try:
        steps = collect_harden_steps(argv)
    except (OSError, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        print(json.dumps({"steps": steps, "error": str(exc)}))
        return 2
    print(json.dumps({"steps": steps}))
    return 0


__all__ = [
    "collect_harden_steps",
    "ensure_firewall_as_root",
    "run_setup_harden",
    "select_firewall_as_root",
]
