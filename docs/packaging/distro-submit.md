# Distro / storefront submissions

oysterAV is published on the AUR only.

| Track | Status | Notes |
|-------|--------|-------|
| **AUR** (`oysterav`) | Available | https://aur.archlinux.org/packages/oysterav. Push the release's `PKGBUILD`/`SRCINFO` after each release ([release.md](release.md)). |
| **Flathub, COPR, Debian, PyPI** | Dropped (2026-12) | The AUR is the only install route; the Flatpak, `.deb`, `.rpm` and PyPI builds were removed. |

## Privileged helper rule

A package must install `oyst-helper` under a **root-owned** `/usr` prefix
and ship [`packaging/polkit/io.github.asafelobotomy.policy`](../../packaging/polkit/io.github.asafelobotomy.policy).
