"""Which folders real-time protection watches by default, and the setup flags for it.

Only the places new files arrive and programs start from: Downloads, the desktop, personal
program folders and AppImages. Every file opened there is checked and a threat is blocked
before it opens. Code, games and caches are left out on purpose: blocking scans there slow
builds and IDEs (the ClamAV developers' own advice), and the scheduled scans cover them.
Folders that don't exist are left out too: clamonacc can't watch a missing folder and
would run with no protection at all (ClamAV issue #186).
"""

from __future__ import annotations

from pathlib import Path

from oyst_core.config import load_config

DEFAULT_PATHS = ("~/Downloads", "~/Desktop", "~/.local/bin", "~/Applications")


def watch_paths(configured: list[str] | None = None) -> list[str]:
    from oyst_core.packs.clamd_ensure import _allowed_include

    wanted = list(configured or []) + [p for p in DEFAULT_PATHS if p not in (configured or [])]
    downloads = Path("~/Downloads").expanduser()
    if not downloads.exists():
        try:
            downloads.mkdir(mode=0o755)
        except OSError:
            pass
    out: list[str] = []
    for raw in wanted:
        path = Path(raw).expanduser()
        if path.is_dir() and not path.is_symlink() and _allowed_include(str(path)):
            resolved = str(path.resolve())
            if resolved not in out:
                out.append(resolved)
    return out


def realtime_args() -> tuple[list[str], str]:
    """(helper flags, why it is skipped)."""
    from oyst_core.packs.clamd_onaccess import probe_onaccess_prevention

    probe = probe_onaccess_prevention()
    if probe.get("classification") == "blocking":
        return [], "real-time protection is already blocking threats"
    paths = watch_paths(load_config().clamonacc.paths)
    if not paths:
        return [], "no folder to watch"
    args = [f"--rt-include={p}" for p in paths]
    conf = probe.get("conf_path")
    user = probe.get("user")
    if conf:
        args.append(f"--rt-conf={conf}")
    if isinstance(user, str) and user.strip():
        args.append(f"--rt-user={user.strip()}")
    from oyst_core.packs.clamonacc import ClamonaccPack

    unit = ClamonaccPack()._systemd_unit()
    if unit:
        args.append(f"--rt-unit={unit}")
    return args, ""


def record_enabled(paths: list[str]) -> None:
    """After the helper turned it on: the settings say so too (Real-time page, guard)."""
    from oyst_core.config import set_config_value

    set_config_value("clamonacc.paths", ",".join(paths))
    set_config_value("clamonacc.prevention", "true")
    set_config_value("clamonacc.enabled", "true")
