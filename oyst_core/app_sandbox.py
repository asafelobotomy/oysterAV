"""Open a downloaded AppImage, program or script in a bubblewrap sandbox, after a scan.

For apps that come neither as a Flatpak (sandboxed already) nor as a Windows app (uQexec has
its own sandbox). The file is first copied into oysterAV's sandbox folder, so what was scanned is
exactly what runs, and a copy that the scan flags or can't check is deleted and never runs.

What the app gets:

- the system's programs read-only (``/usr``) and only the settings a program needs from
  ``/etc`` (fonts, certificates, time zone, name lookups: ``ETC``), its own private home
  (``~/.local/share/oysterav/sandbox/NAME/home``, kept between runs), a private ``/tmp``;
- a restricted Wayland display (``wayland_context``: no screen capture, no clipboard manager,
  no made-up key presses) and the GPU, so windows work; the plain display only where the
  compositor can't restrict one, and then it says so. No X11, no session bus (no
  notifications, keyring, portals), no sound or microphone;
- no network unless ``--network`` is given; no capabilities, no other users' processes;
- a clean environment: only ``PATH``, ``HOME``, ``LANG``, ``TERM``, ``WAYLAND_DISPLAY`` and
  ``XDG_RUNTIME_DIR``.

AppImages run with ``APPIMAGE_EXTRACT_AND_RUN=1`` (they unpack into the private ``/tmp``; FUSE
isn't available inside a sandbox).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from pathlib import Path

ELF = b"\x7fELF"
APPIMAGE_MAGIC = b"AI\x02"
INSIDE = "/run/oysterav-app"
# What a program needs from /etc to start, draw text, look up names and trust certificates.
# Not the rest: who uses this computer, its networks, printers, mounts and services.
ETC = (
    "ld.so.cache ld.so.conf ld.so.conf.d fonts ssl ca-certificates pki crypto-policies "
    "nsswitch.conf resolv.conf hosts host.conf gai.conf protocols services localtime timezone "
    "locale.conf os-release xdg gtk-2.0 gtk-3.0 gtk-4.0 mime.types alternatives vulkan glvnd "
    "OpenCL drirc terminfo shells java java-openjdk mono"
).split()
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def kind_of(path: Path) -> str:
    """ "appimage", "program", "script" or "" (not something that runs)."""
    try:
        with path.open("rb") as f:
            head = f.read(16)
    except OSError:
        return ""
    if head.startswith(ELF):
        return "appimage" if head[8:11] == APPIMAGE_MAGIC else "program"
    return "script" if head.startswith(b"#!") else ""


def sandbox_name(path: Path) -> str:
    stem = _SAFE.sub("-", path.name)[:40].strip("-.") or "app"
    digest = hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:8]
    return f"{stem}-{digest}"


def sandbox_dir(name: str) -> Path:
    from oyst_core.config import data_dir

    return data_dir() / "sandbox" / name


def stage(path: Path, name: str) -> Path:
    """Copy the file into the sandbox folder (mode 0700): the copy is scanned and run."""
    base = sandbox_dir(name)
    (base / "home").mkdir(parents=True, exist_ok=True, mode=0o700)
    home = os.environ.get("HOME", "/home/user")
    me = f"user:x:{os.getuid()}:{os.getgid()}:user:{home}:/bin/sh\n"
    (base / "passwd").write_text(me, encoding="utf-8")
    (base / "group").write_text(f"user:x:{os.getgid()}:\n", encoding="utf-8")
    target = base / "app" / _SAFE.sub("-", path.name)[:80]
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_suffix(target.suffix + ".part")
    shutil.copyfile(path, tmp, follow_symlinks=True)
    os.chmod(tmp, 0o700)
    os.replace(tmp, target)
    return target


def _system_links(root: Path = Path("/")) -> list[str]:
    args: list[str] = []
    for name in ("bin", "sbin", "lib", "lib64"):
        p = root / name
        if p.is_symlink():
            args += ["--symlink", os.readlink(p), f"/{name}"]
        elif p.is_dir():
            args += ["--ro-bind", f"/{name}", f"/{name}"]
    return args


def bwrap_argv(
    app: Path,
    home: Path,
    kind: str,
    *,
    network: bool,
    env: dict[str, str],
    args: list[str] | None = None,
    root: Path = Path("/"),
    display: Path | None = None,
) -> list[str]:
    """The bubblewrap command line (``bwrap`` first). Pure: nothing runs here.
    ``display`` is a restricted Wayland socket (``wayland_context``) to show as the display."""
    user_home = env.get("HOME", "/home/user")
    runtime = env.get("XDG_RUNTIME_DIR", "")
    wayland = env.get("WAYLAND_DISPLAY", "")
    argv = ["bwrap", "--unshare-all", *(["--share-net"] if network else [])]
    argv += ["--die-with-parent", "--new-session", "--clearenv"]
    argv += ["--ro-bind", "/usr", "/usr", *_system_links(root), "--dir", "/etc"]
    for name in ETC:
        if (root / "etc" / name).exists():
            argv += ["--ro-bind", f"/etc/{name}", f"/etc/{name}"]
    # Its own name only: who else uses this computer is not its business.
    for name in ("passwd", "group"):  # written by stage()
        if (home.parent / name).is_file():
            argv += ["--ro-bind", str(home.parent / name), f"/etc/{name}"]
    # A fresh, empty /tmp inside the sandbox (not the host's).
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"]  # nosec B108
    if (root / "dev/dri").is_dir():
        argv += ["--dev-bind", "/dev/dri", "/dev/dri"]
    argv += ["--bind", str(home), user_home, "--chdir", user_home]
    argv += ["--ro-bind", str(app.parent), INSIDE]
    if display is not None and runtime:  # the restricted display, under the usual name
        argv += ["--dir", runtime, "--ro-bind", str(display), f"{runtime}/wayland-0"]
        argv += ["--setenv", "XDG_RUNTIME_DIR", runtime, "--setenv", "WAYLAND_DISPLAY", "wayland-0"]
    elif runtime and wayland and not wayland.startswith("/"):
        argv += ["--dir", runtime, "--ro-bind", f"{runtime}/{wayland}", f"{runtime}/{wayland}"]
        argv += ["--setenv", "XDG_RUNTIME_DIR", runtime, "--setenv", "WAYLAND_DISPLAY", wayland]
    argv += ["--setenv", "HOME", user_home, "--setenv", "PATH", "/usr/local/bin:/usr/bin"]
    argv += [
        "--setenv",
        "LANG",
        env.get("LANG", "C.UTF-8"),
        "--setenv",
        "TERM",
        env.get("TERM", "dumb"),
    ]
    if kind == "appimage":
        argv += ["--setenv", "APPIMAGE_EXTRACT_AND_RUN", "1"]
    return [*argv, "--", f"{INSIDE}/{app.name}", *(args or [])]


def what_it_gets(*, network: bool) -> list[str]:
    return [
        "Its own private home folder, kept between runs; not your files",
        "The system's programs, read-only, and only the settings a program needs",
        "A window on your screen and the graphics card; not what is on the screen or the "
        "clipboard, where the desktop can hold that back (Hyprland, sway, KDE and GNOME can)",
        "The internet" if network else "No network",
        "No sound or microphone, no X11, no session bus (no keyring, no notifications)",
    ]


__all__ = [
    "INSIDE",
    "bwrap_argv",
    "kind_of",
    "sandbox_dir",
    "sandbox_name",
    "stage",
    "what_it_gets",
]
