"""oysterAV GUI entry."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv if argv is None else argv)
    # Answer in a terminal without opening a window (or needing a display).
    if "--version" in args[1:] or "-V" in args[1:]:
        from oysterav import __version__

        print(f"oysterAV {__version__}")
        return
    if "--help" in args[1:] or "-h" in args[1:]:
        print(
            "Usage: oysterav [--minimized]\n\n"
            "Opens the oysterAV window. --minimized starts it in the tray.\n"
            "The command-line tool is oyst-cli (see oyst-cli --help)."
        )
        return
    try:
        from oysterav.gui.app import OysterApp
    except ImportError as exc:
        print(
            "oysterAV GUI requires GTK4: install with uv sync --extra gui",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    start_minimized = "--minimized" in args
    cleaned = [args[0], *[a for a in args[1:] if a != "--minimized"]]
    app = OysterApp(start_minimized=start_minimized)
    sys.exit(app.run(cleaned))


if __name__ == "__main__":
    main()
