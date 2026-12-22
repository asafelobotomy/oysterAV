"""Detect and apply pack/service package updates plus signature refresh."""

from __future__ import annotations

import logging
from typing import Any

from oyst_core.app_release import PACKAGED_UPDATE
from oyst_core.events import EventLog
from oyst_core.pack_install import PACK_AUR_ONLY_ARCH
from oyst_core.packs.base import detect_distro_family
from oyst_core.packs.fangfrisch import FangfrischPack
from oyst_core.packs.freshclam import FreshclamPack
from oyst_core.packs.maldet import MaldetPack
from oyst_core.packs.rkhunter import RKHunterPack
from oyst_core.privilege import build_update_all_plan, run_privilege_concert
from oyst_core.privilege.plan import PrivilegePlan
from oyst_core.privileged.helper import run_privileged_aur_install
from oyst_core.privileged.runner import CommandResult
from oyst_core.runtime.bootstrap import update_runtime
from oyst_core.runtime.manifest import is_full_mode
from oyst_core.updates_query import (
    installed_pack_names,
    query_package_upgrades,
    relevant_pack_names,
    tracked_packages,
)

_logger = logging.getLogger("oyst.updates")


def format_update_status_line(update: dict[str, Any]) -> str:
    """Status-bar copy for one available update."""
    name = str(update.get("name") or "pack")
    current = str(update.get("current") or "?")
    available = str(update.get("available") or "?")
    if str(update.get("kind") or "") == "app":
        return f"oysterAV {current} > {available} is out. {PACKAGED_UPDATE}"
    return f"An update for {name} {current} > {available} is available!"


def check_available_updates(*, include_app: bool = True) -> dict[str, Any]:
    """Return available updates for oysterAV itself and pack/service packages.

    App freshness comes from GitHub Releases (best-effort; failures are ignored).
    Pack upgrades use the host package manager only (no polkit). Full-mode
    private runtime packs without a system package are skipped.
    """
    updates: list[dict[str, Any]] = []
    if include_app:
        from oyst_core.app_release import app_update_entry

        app = app_update_entry()
        if app is not None:
            updates.append(app)

    family = detect_distro_family()
    installed_packs = installed_pack_names()
    relevant_packs = relevant_pack_names(installed_packs)
    tracked = tracked_packages(family, relevant_packs)
    if tracked:
        raw = query_package_upgrades(family)
        seen_names: set[str] = set()
        for pkg, current, available in raw:
            if pkg not in tracked:
                continue
            display = tracked[pkg]
            if display in seen_names:
                continue
            seen_names.add(display)
            updates.append(
                {
                    "kind": "pack",
                    "name": display,
                    "package": pkg,
                    "current": current,
                    "available": available,
                }
            )

    message = format_update_status_line(updates[0]) if updates else ""
    return {"ok": True, "updates": updates, "message": message}


def plan_update_all() -> PrivilegePlan:
    """Build the PrivilegePlan for Update all (GUI/CLI disclosure)."""
    check = check_available_updates()
    updates_raw = check.get("updates") or []
    updates = [u for u in updates_raw if isinstance(u, dict)]
    family = detect_distro_family()
    packages = _unique_packages(updates)
    official, _aur = _split_official_and_aur(packages, updates, family)
    rkh = RKHunterPack()
    rkh_installed = bool(rkh.doctor().installed)
    return build_update_all_plan(
        official_packages=official,
        family=family,
        include_rkh_update=rkh_installed,
        include_rkh_propupd=rkh_installed,
    )


def apply_all_updates(*, confirm_aur: bool = False) -> dict[str, Any]:
    """Check package upgrades, elevate once for packages+rkh, then refresh definitions.

    Steps: update-concert (official packages, rkhunter --update/--propupd) →
    AUR (user-mode, only with ``confirm_aur``) → freshclam/runtime → fangfrisch →
    maldet sigs. AUR upgrades build an unreviewed PKGBUILD with --noconfirm, so —
    like the initial install — they need explicit consent; default is to skip.
    """
    events = EventLog()
    check = check_available_updates()
    updates_raw = check.get("updates") or []
    updates = [u for u in updates_raw if isinstance(u, dict)]
    steps: list[dict[str, Any]] = []

    family = detect_distro_family()
    packages = _unique_packages(updates)
    official, aur = _split_official_and_aur(packages, updates, family)
    rkh = RKHunterPack()
    rkh_installed = bool(rkh.doctor().installed)
    plan = build_update_all_plan(
        official_packages=official,
        family=family,
        include_rkh_update=rkh_installed,
        include_rkh_propupd=rkh_installed,
    )
    if plan.needs_elevation:
        concert_steps = run_privilege_concert(plan)
        steps.extend(_normalize_concert_steps(concert_steps))
    else:
        steps.append(
            {
                "step": "packages",
                "ok": True,
                "skipped": True,
                "packages": packages,
                "message": "No elevated package upgrades",
            }
        )

    if aur:
        steps.append(_apply_aur_upgrades(aur, confirm_aur=confirm_aur))

    steps.append(_step_freshclam_or_runtime())
    steps.append(_step_fangfrisch())
    steps.append(_step_yara())
    if not rkh_installed:
        steps.append(_step_rkhunter_update())
    steps.append(_step_maldet_sigs())
    if not rkh_installed:
        steps.append(_step_rkhunter_propupd())

    failed = [s for s in steps if not s.get("ok") and not s.get("skipped")]
    ok = not failed
    if ok:
        message = (
            f"Update all finished ({sum(1 for s in steps if s.get('ok'))}/{len(steps)} steps OK)"
        )
    else:
        names = ", ".join(str(s.get("step") or "?") for s in failed)
        message = f"Update all finished with failures: {names}"
    result = {
        "ok": ok,
        "updates": updates,
        "packages_upgraded": list(official) + (list(aur) if confirm_aur else []),
        "steps": steps,
        "message": message,
    }
    events.log("updates", "apply completed", {"ok": ok, "steps": [s.get("step") for s in steps]})
    return result


def _normalize_concert_steps(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        step = dict(item)
        if "step" not in step and "id" in step:
            step["step"] = step["id"]
        out.append(step)
    return out


def _apply_aur_upgrades(packages: list[str], *, confirm_aur: bool = False) -> dict[str, Any]:
    if not packages:
        return {
            "step": "packages-aur",
            "ok": True,
            "skipped": True,
            "packages": [],
            "message": "No AUR upgrades",
        }
    if not confirm_aur:
        names = " ".join(packages)
        return {
            "step": "packages-aur",
            "ok": True,
            "skipped": True,
            "packages": packages,
            "message": (
                f"AUR upgrades skipped ({names}): review the PKGBUILD and upgrade with "
                f"your AUR helper, e.g. `yay -S {names}`"
            ),
        }
    res = run_privileged_aur_install(packages)
    return {
        "step": "packages-aur",
        "ok": res.returncode == 0,
        "packages": packages,
        "message": _command_message("aur", res),
    }


def _unique_packages(updates: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in updates:
        if str(item.get("kind") or "pack") == "app":
            continue
        pkg = str(item.get("package") or "").strip()
        if not pkg or pkg in seen:
            continue
        seen.add(pkg)
        out.append(pkg)
    return out


def _split_official_and_aur(
    packages: list[str],
    updates: list[dict[str, Any]],
    family: str,
) -> tuple[list[str], list[str]]:
    pack_by_pkg = {
        str(item.get("package")): str(item.get("name") or "")
        for item in updates
        if item.get("package")
    }
    official: list[str] = []
    aur: list[str] = []
    for pkg in packages:
        pack_name = pack_by_pkg.get(pkg, "")
        if family == "arch" and pack_name in PACK_AUR_ONLY_ARCH:
            aur.append(pkg)
        else:
            official.append(pkg)
    return official, aur


def _command_message(label: str, res: CommandResult) -> str:
    detail = (res.stderr or res.stdout or "").strip()
    if res.returncode == 0:
        return f"{label}: ok" if not detail else f"{label}: ok ({detail[:120]})"
    return f"{label}: failed ({detail[:200] or f'exit {res.returncode}'})"


def update_definitions() -> dict[str, Any]:
    """Fetch every set of threat definitions oysterAV uses, as the signed-in user.

    ClamAV's signatures, the extra ClamAV feeds (fangfrisch), YARA rules and maldet's signatures:
    the definition steps of Update all, without package upgrades or an administrator password,
    and never the system file record (refreshing it needs a person's judgement). uQ's Security
    island runs this from its "Update definitions & signatures" row.
    """
    steps = [_step_freshclam_or_runtime(), _step_fangfrisch(), _step_yara(), _step_maldet_sigs()]
    failed = [s for s in steps if not s.get("ok") and not s.get("skipped")]
    ran = [s for s in steps if not s.get("skipped")]
    if failed:
        names = ", ".join(str(s.get("step") or "?") for s in failed)
        message = f"Some definitions did not update: {names}"
    else:
        message = f"Definitions and signatures are up to date ({len(ran)} of {len(ran)} sets)"
    EventLog().log(
        "updates", "definitions updated", {"ok": not failed, "steps": [s["step"] for s in steps]}
    )
    if failed:
        _logger.warning("[OYSTERAV-008] signatures not updated: %s", message)
    return {"ok": not failed, "steps": steps, "message": message}


def _step_freshclam_or_runtime() -> dict[str, Any]:
    fresh = FreshclamPack()
    if fresh.doctor().installed:
        ok, msg = fresh.update()
        return {"step": "freshclam", "ok": ok, "message": str(msg)[:200]}
    if is_full_mode():
        result = update_runtime()
        return {
            "step": "runtime.update",
            "ok": bool(result.get("ok")),
            "message": str(result.get("message", result.get("clamav", "")))[:200],
        }
    return {"step": "freshclam", "ok": True, "skipped": True, "message": "freshclam not installed"}


def _step_yara() -> dict[str, Any]:
    from oyst_core import yara_rules
    from oyst_core.config_io import load_config

    if not load_config().yara.enabled:
        return {"step": "yara", "ok": True, "skipped": True}
    res = yara_rules.update()
    return {"step": "yara", "ok": bool(res.get("ok")), "message": str(res.get("message"))[:200]}


def _step_fangfrisch() -> dict[str, Any]:
    fang = FangfrischPack()
    if fang.doctor().installed:
        ok, msg = fang.refresh()
        return {"step": "fangfrisch", "ok": ok, "message": str(msg)[:200]}
    return {"step": "fangfrisch", "ok": True, "skipped": True}


def _step_rkhunter_update() -> dict[str, Any]:
    rkh = RKHunterPack()
    if rkh.doctor().installed:
        ok, msg = rkh.update()
        return {"step": "rkhunter-update", "ok": ok, "message": str(msg)[:200]}
    return {"step": "rkhunter-update", "ok": True, "skipped": True}


def _step_maldet_sigs() -> dict[str, Any]:
    maldet = MaldetPack()
    if maldet.doctor().installed:
        ok, msg = maldet.update_sigs()
        return {"step": "maldet-sigs", "ok": ok, "message": str(msg)[:200]}
    return {"step": "maldet-sigs", "ok": True, "skipped": True}


def _step_rkhunter_propupd() -> dict[str, Any]:
    rkh = RKHunterPack()
    if rkh.doctor().installed:
        ok, msg = rkh.propupd()
        return {"step": "rkhunter-propupd", "ok": ok, "message": str(msg)[:200]}
    return {"step": "rkhunter-propupd", "ok": True, "skipped": True}
