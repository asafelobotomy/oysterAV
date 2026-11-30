"""System health assessment for CLI and GUI (`status.assess` / Dashboard banner)."""

from __future__ import annotations

from typing import Any, Literal

from oyst_core.models import PackTier
from oyst_core.packs.clamav_version import cache_is_safe
from oyst_core.privileged.helper_clamd_unit import host_daily_signatures_present

SIGNATURE_STALE_HOURS = 48

HealthSeverity = Literal["ok", "info", "medium", "high", "critical"]


def _issue(
    code: str,
    severity: HealthSeverity,
    title: str,
    detail: str,
    action: str,
) -> dict[str, str]:
    return {
        "code": code,
        "severity": severity,
        "title": title,
        "detail": detail,
        "recommended_action": action,
    }


def assess_health(status: dict[str, Any]) -> dict[str, Any]:
    """Evaluate aggregate status and return structured health assessment."""
    issues: list[dict[str, str]] = []
    packs = status.get("packs", [])

    missing_required = [
        p for p in packs if p.get("tier") == PackTier.REQUIRED.value and not p.get("installed")
    ]
    if missing_required:
        names = ", ".join(str(p.get("name", "?")) for p in missing_required)
        issues.append(
            _issue(
                "missing_required_packs",
                "critical",
                "Some required security tools are not installed",
                f"Missing: {names}",
                "Run: oyst-cli setup run --skip-schedule or oyst-cli packs install <name>",
            ),
        )

    sig_hours = status.get("signature_age_hours")
    if isinstance(sig_hours, (int, float)) and sig_hours > SIGNATURE_STALE_HOURS:
        issues.append(
            _issue(
                "stale_signatures",
                "high",
                "Virus definitions are out of date",
                f"They were last updated {int(sig_hours)} hours ago.",
                "Run: oyst-cli runtime bootstrap --skip-install or oyst-cli freshclam update",
            ),
        )

    clamav_installed = any(p.get("name") == "clamav" and p.get("installed") for p in packs) or any(
        p.get("name") == "freshclam" and p.get("installed") for p in packs
    )
    if clamav_installed and not host_daily_signatures_present():
        issues.append(
            _issue(
                "signatures_missing",
                "high",
                "Virus definitions are missing",
                "ClamAV has no virus definitions yet, so it cannot scan until they are downloaded.",
                "Run: oyst-cli freshclam update",
            ),
        )
    elif clamav_installed and not status.get("clamd_running", False):
        issues.append(
            _issue(
                "clamd_down",
                "medium",
                "The background virus scanner is not running",
                "Scans still work but are slower until it is started.",
                "Run: oyst-cli clamav clamd ensure",
            ),
        )

    if status.get("clamonacc_prevention_requested") and not status.get(
        "clamonacc_prevention_enforced",
        False,
    ):
        onaccess = status.get("clamonacc_onaccess")
        classification = ""
        if isinstance(onaccess, dict):
            classification = str(onaccess.get("classification") or "")
        if classification == "impossible":
            issues.append(
                _issue(
                    "clamonacc_prevention_impossible",
                    "medium",
                    "Blocking infected files is not possible on this kernel",
                    "The kernel was built without the feature blocking needs "
                    "(CONFIG_FANOTIFY_ACCESS_PERMISSIONS).",
                    "Set clamonacc.prevention false, or use a kernel with "
                    "fanotify access permissions",
                ),
            )
        elif classification == "block_misconfigured":
            issues.append(
                _issue(
                    "clamonacc_prevention_misconfigured",
                    "medium",
                    "Blocking infected files is set up wrongly",
                    "ClamAV's settings use OnAccessMountPath together with blocking, and the two "
                    "do not work together. Use OnAccessIncludePath only.",
                    "See docs/user-guide/clamonacc-prevention.md",
                ),
            )
        elif classification == "handoff_required":
            issues.append(
                _issue(
                    "clamonacc_prevention_unmanaged",
                    "medium",
                    "Blocking infected files could not be checked",
                    "Blocking is switched on, but ClamAV's settings file (clamd.conf) could not "
                    "be read to confirm it.",
                    "Install/configure host ClamAV, or set clamonacc.prevention false",
                ),
            )
        else:
            issues.append(
                _issue(
                    "clamonacc_prevention_unmanaged",
                    "medium",
                    "Blocking infected files is switched on but not working",
                    "ClamAV's own settings do not have blocking turned on yet, so threats are "
                    "reported but not blocked.",
                    "Set OnAccessPrevention yes in clamd.conf "
                    "(docs/user-guide/clamonacc-prevention.md), or run: "
                    "oyst-cli clamonacc ensure-prevention --confirm — or set "
                    "clamonacc.prevention false",
                ),
            )

    onaccess = status.get("clamonacc_onaccess")
    if isinstance(onaccess, dict):
        sidecars = onaccess.get("conflict_sidecars")
        if isinstance(sidecars, list) and sidecars:
            issues.append(
                _issue(
                    "clamd_conf_package_conflict",
                    "medium",
                    "A system update left a second copy of ClamAV's settings",
                    "Found: " + ", ".join(str(s) for s in sidecars) + ". "
                    "Merge it into clamd.conf by hand before changing ClamAV settings here.",
                    "See docs/user-guide/clamonacc-prevention.md "
                    "(do not auto-merge .rpmnew/.dpkg-dist)",
                ),
            )
        if status.get("clamd_running") and onaccess.get("disable_cache") is not True:
            # Only warn when conf is readable enough to probe, and only on ClamAV older than
            # 1.5.0, whose cache was MD5 based.
            if onaccess.get("conf_path") and not cache_is_safe():
                issues.append(
                    _issue(
                        "clamd_disable_cache_unset",
                        "info",
                        "The scanner's result cache is on",
                        "On this older ClamAV the cache can hide a threat written just after "
                        "a clean scan. Switching it off is safer.",
                        "Run: oyst-cli clamav ensure-disable-cache --confirm "
                        "(skips if an admin set DisableCache no outside oysterAV)",
                    ),
                )

    fangfrisch = next((p for p in packs if p.get("name") == "fangfrisch"), None)
    if fangfrisch and fangfrisch.get("installed"):
        providers = status.get("fangfrisch_providers")
        if isinstance(providers, list) and not providers:
            issues.append(
                _issue(
                    "fangfrisch_no_providers",
                    "info",
                    "Extra virus definitions are switched off",
                    "No extra definition source is chosen, so only ClamAV's own are updated.",
                    "Run: oyst-cli config set fangfrisch.providers sanesecurity",
                ),
            )

    active_job = status.get("active_job")
    if active_job:
        issues.append(
            _issue(
                "active_job",
                "info",
                "A scan is running",
                "Results appear on the Scan tab when it finishes.",
                "Wait for the scan to finish or check: oyst-cli history --json",
            ),
        )

    severity_order: tuple[HealthSeverity, ...] = (
        "critical",
        "high",
        "medium",
        "info",
        "ok",
    )
    overall: HealthSeverity = "ok"
    for level in severity_order:
        if any(i["severity"] == level for i in issues):
            overall = level
            break

    show_banner = overall in ("critical", "high", "medium", "info")
    if overall == "ok":
        banner_title = "System protected"
        banner_body = "All required security tools are installed."
    else:
        banner_title = issues[0]["title"]
        banner_body = issues[0]["detail"]

    recommended_actions = [i["recommended_action"] for i in issues if i["recommended_action"]]

    return {
        "severity": overall,
        "show_banner": show_banner,
        "banner_title": banner_title,
        "banner_body": banner_body,
        "issues": issues,
        "recommended_actions": recommended_actions,
    }
