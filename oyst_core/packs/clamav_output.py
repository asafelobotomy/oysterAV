"""clamscan output: findings, per-file progress, and a quick file count for a progress total."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from pathlib import Path

from oyst_core.models import Finding, FindingSeverity

_NOT_FILE_PREFIXES = ("ERROR:", "WARNING:", "LibClamAV", "----------- SCAN SUMMARY")


def is_file_line(line: str) -> bool:
    """One scanned file: ``<path>: OK``, ``<path>: <threat> FOUND``, ``<path>: Empty file``..."""
    return ": " in line and line.startswith("/") and not line.startswith(_NOT_FILE_PREFIXES)


def keep_line(line: str) -> bool:
    """What the parser needs: everything but the millions of clean-file lines."""
    return not line.endswith(": OK")


def count_files(paths: list[str], exclude_regexes: list[str], budget_s: float = 20.0) -> int | None:
    """Files clamscan -r will visit (no symlinks followed, dirs matching the clamscan
    --exclude-dir regexes skipped), or None when counting takes longer than ``budget_s``
    (the scan then shows a running count)."""
    stop = time.monotonic() + budget_s
    skip = [re.compile(r) for r in exclude_regexes]
    total = 0
    for raw in paths:
        root = Path(raw).expanduser()
        if root.is_file():
            total += 1
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d for d in dirnames if not any(r.search(os.path.join(dirpath, d)) for r in skip)
            ]
            total += len(filenames)
            if time.monotonic() > stop:
                return None
    return total


def parse_clamscan_stdout(pack: str, stdout: str) -> list[Finding]:
    """Parse ``<path>: <threat> FOUND`` lines from clamscan/clamdscan stdout.

    Paths may contain ``:`` (split on the *last* ``": "``) and newlines: a
    filename with an embedded newline prints as orphan line(s) followed by
    the result line, so orphans are re-joined onto the next result line's
    path. Only lines that *end* in `` FOUND`` are detections.
    """
    findings: list[Finding] = []
    pending: list[str] = []
    for line in stdout.split("\n"):
        if line.startswith("----------- SCAN SUMMARY"):
            break
        head, sep, status = line.rpartition(": ")
        if not sep or not head:
            if line:
                pending.append(line)
            continue
        fpath = "\n".join([*pending, head])
        pending = []
        if not status.endswith(" FOUND"):
            continue
        threat = status[: -len(" FOUND")].strip()
        findings.append(
            Finding(
                pack=pack,
                path=fpath,
                threat_name=threat or "unknown",
                severity=FindingSeverity.HIGH,
                message=line.strip(),
                raw_line=line,
            )
        )
    return findings


# With AlertExceedsMax ClamAV names what it skipped for a limit instead of calling it clean.
LIMIT_PREFIX = "Heuristics.Limits.Exceeded"
NOT_CHECKED = "Not checked: over the scan limits"


def only_limit_errors(stdout: str, stderr: str) -> bool:
    """clamscan 1.5 exits 2 over a skipped-for-size file (``<path>: Virus(es) detected ERROR``
    after its ``Heuristics.Limits.Exceeded`` line). True when that is the only kind of error."""
    limited = {
        line.rpartition(": ")[0]
        for line in stdout.split("\n")
        if line.rpartition(": ")[2].startswith(LIMIT_PREFIX) and line.endswith(" FOUND")
    }
    errors = [line for line in stdout.split("\n") if line.endswith(" ERROR")]
    errors += [line for line in stderr.split("\n") if line.startswith("ERROR:")]
    return bool(errors) and all(
        line.endswith(": Virus(es) detected ERROR")
        and line[: -len(": Virus(es) detected ERROR")] in limited
        for line in errors
    )


def fold_not_checked(pack: str, findings: list[Finding]) -> list[Finding]:
    """Real findings, plus ONE note for every file a size or depth limit kept from a check.

    Such a file is neither clean nor a threat. Until 0.28.1 it was silently counted as clean.
    """
    skipped = [f.path for f in findings if f.threat_name.startswith(LIMIT_PREFIX)]
    if not skipped:
        return findings
    real = [f for f in findings if not f.threat_name.startswith(LIMIT_PREFIX)]
    count = len(skipped)
    shown = ", ".join(skipped[:5]) + (f" and {count - 5} more" if count > 5 else "")
    words = "1 file was" if count == 1 else f"{count} files were"
    note = Finding(
        pack=pack,
        path=skipped[0] if count == 1 else f"{count} files",
        threat_name=NOT_CHECKED,
        severity=FindingSeverity.INFO,
        message=f"{words} too large or too deeply packed to check: {shown}",
        raw_line="\n".join(skipped[:200]),
        note=(
            f"{words} over the scan limits, so not checked. That is neither clean nor a threat. "
            "To check them, raise Largest file to scan in Preferences, or scan the file itself."
        ),
        resolved=True,
    )
    return [*real, note]


def file_counter(
    on_progress: Callable[[int, int | None], None], total: int | None
) -> Callable[[str], None]:
    """A clamscan line hook: counts scanned files and passes (done, total) on."""
    seen = [0]
    on_progress(0, total)

    def on_line(line: str) -> None:
        if is_file_line(line):
            seen[0] += 1
            on_progress(seen[0], total)

    return on_line
