"""How long the root helper waits for a program it starts. Nothing it runs may hang it for ever:
a stuck helper holds a password prompt's worth of rights and whatever lock it took."""

from __future__ import annotations

CONTROL_S = 180  # systemctl, sysctl, firewall and fail2ban commands: seconds each
INSTALL_S = 3600  # a scanner's own install script
SCAN_S = 6 * 3600  # rkhunter, lynis, chkrootkit, a root ClamAV scan
TIMED_OUT = 124  # the helper's exit code, as coreutils timeout uses

__all__ = ["CONTROL_S", "INSTALL_S", "SCAN_S", "TIMED_OUT"]
