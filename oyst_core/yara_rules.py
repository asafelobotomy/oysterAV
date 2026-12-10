"""Opt-in YARA rules for Linux threats (YARA Forge "core"), compiled once for fast scans.

ClamAV's signatures lean towards Windows, so this adds rules written for Linux malware (ELF
programs, shell droppers, miners, rootkits, webshells). Source: YARA Forge's core set, which
already drops rules with a high false-positive rate or a heavy performance cost. From it we
keep only rules about Linux threats, compile them once with ``yarac`` (so each scan loads a
ready rule file instead of parsing thousands of rules), and keep both in
``~/.local/share/oysterav/yara/``. ``yara.enabled`` (off by default) adds the yara pack to the
quick and full scans. Nothing runs or downloads until the person turns it on.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core.config_io import data_dir

SOURCE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
MAX_DOWNLOAD = 64 * 1024 * 1024
TIMEOUT_S = 60
_RULE = re.compile(r"^(?:private\s+)?rule\s+\w+", re.M)
_LINUX = re.compile(
    r"linux|\belf\b|unix|mirai|gafgyt|bashlite|xorddos|xor_ddos|tsunami|kaiji|kinsing|xmrig|"
    r"coinminer|cryptominer|rootkit|reptile|diamorphine|bpfdoor|symbiote|ebpf",
    re.I,
)
_ELF_MAGIC = ("0x464c457f", "\\x7felf", "{ 7f 45 4c 46")
_WINDOWS = ("0x5a4d", "pe.", "windows", "win32", "win64", "dotnet.", '.exe"', "mz_header")
_NAME = re.compile(r"^(?:private\s+)?rule\s+(\w+)")
_WORD = re.compile(r"\b[A-Za-z_]\w*\b")


def folder() -> Path:
    return data_dir() / "yara"


def compiled_path() -> Path:
    return folder() / "linux.yarc"


def yara_binary() -> str | None:
    return shutil.which("yara")


def yarac_binary() -> str | None:
    return shutil.which("yarac")


def ready() -> bool:
    return compiled_path().is_file() and yara_binary() is not None


def split_rules(text: str) -> tuple[str, list[str]]:
    """(the imports at the top, each rule's text). Rules start at column 0 ``rule NAME``."""
    starts = [m.start() for m in _RULE.finditer(text)]
    if not starts:
        return "", []
    head = text[: starts[0]]
    imports = "\n".join(line for line in head.splitlines() if line.startswith("import "))
    rules = [text[a:b].rstrip() for a, b in zip(starts, [*starts[1:], len(text)], strict=False)]
    return imports, rules


def is_linux(rule: str) -> bool:
    low = rule.lower()
    name = rule_name(rule).lower()
    if any(m in low for m in _WINDOWS) or any(m in name for m in ("win_", "_win", "dll")):
        return False
    head = rule.split("condition:")[0]
    return bool(_LINUX.search(head)) or any(m in low for m in _ELF_MAGIC)


def rule_name(rule: str) -> str:
    m = _NAME.match(rule)
    return m.group(1) if m else ""


def with_dependencies(keep: list[str], every: list[str]) -> list[str]:
    """Add the (private) rules the kept ones refer to, in file order."""
    by_name = {rule_name(r): r for r in every}
    wanted = {rule_name(r) for r in keep}
    todo = list(keep)
    while todo:
        cond = todo.pop().split("condition:", 1)[-1]
        for word in _WORD.findall(cond):
            if word in by_name and word not in wanted:
                wanted.add(word)
                todo.append(by_name[word])
    return [r for r in every if rule_name(r) in wanted]


def _download(url: str = SOURCE) -> bytes:
    from oyst_core.net_util import https_urlopen, read_limited

    with https_urlopen(url, timeout=TIMEOUT_S) as res:
        data: bytes = read_limited(res, MAX_DOWNLOAD)
    return data


def _rules_from_zip(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = [n for n in zf.namelist() if n.endswith((".yar", ".yara"))]
        if not names:
            raise ValueError("the download holds no YARA rules")
        return "\n".join(zf.read(n).decode("utf-8", "replace") for n in names)


def _compile(source: Path, out: Path) -> tuple[bool, str]:
    tool = yarac_binary()
    if not tool:
        return False, "yarac is missing (install the yara package)"
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv
            [tool, "-w", str(source), str(out)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return res.returncode == 0, (res.stderr or res.stdout).strip()[:500]


def update(fetch: Any = _download) -> dict[str, Any]:
    """Download, keep the Linux rules, compile. The old rules stay if anything fails."""
    if not yara_binary():
        return {"ok": False, "message": "Install the yara package first (pacman -S yara)."}
    try:
        imports, rules = split_rules(_rules_from_zip(fetch()))
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        return {"ok": False, "message": f"Couldn't get the rules: {exc}"}
    keep = with_dependencies([r for r in rules if is_linux(r)], rules)
    if not keep:
        return {"ok": False, "message": "No Linux rules found in the download."}
    base = folder()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    source, staged = base / "linux.yar.new", base / "linux.yarc.new"
    source.write_text(imports + "\n\n" + "\n\n".join(keep) + "\n", encoding="utf-8")
    ok, detail = _compile(source, staged)
    if not ok:
        source.unlink(missing_ok=True)
        return {"ok": False, "message": f"The rules didn't compile: {detail}"}
    source.replace(base / "linux.yar")
    staged.replace(compiled_path())
    meta = {
        "at": datetime.now().isoformat(timespec="seconds"),
        "rules": len(keep),
        "of": len(rules),
    }
    (base / "meta.json").write_text(json.dumps(meta) + "\n", encoding="utf-8")
    return {"ok": True, "message": f"{len(keep)} Linux rules ready (of {len(rules)}).", **meta}


def status() -> dict[str, Any]:
    try:
        meta = json.loads((folder() / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    return {
        "installed": yara_binary() is not None,
        "ready": ready(),
        "rules": meta.get("rules", 0),
        "updated_at": meta.get("at", ""),
        "source": SOURCE,
    }


__all__ = [
    "compiled_path",
    "is_linux",
    "ready",
    "split_rules",
    "status",
    "update",
    "with_dependencies",
]
