"""The app as CI's speed check (check-uq-speed.py) opens it: oysterAV's own window at rest.

Two things are left out because they are meant to be busy or in the way: the first-run setup
window, which holds the main one open until it is closed, and the security headlines, which
scroll in the window in use whenever the feeds can be reached.
"""

from __future__ import annotations

from oysterav.gui import app
from oysterav.gui.widgets.status_bar import StatusBar
from oysterav.main import main

if __name__ == "__main__":
    app.should_show_wizard = lambda _client: False
    StatusBar._may_scroll = lambda _bar: False  # type: ignore[method-assign]
    main()
