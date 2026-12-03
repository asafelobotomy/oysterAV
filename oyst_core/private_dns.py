"""Private DNS: systemd-resolved asks one chosen provider, encrypted (DNS-over-TLS), and no other.

oysterAV's one drop-in, ``/etc/systemd/resolved.conf.d/90-oysterav-dns.conf``: the provider's
servers with their TLS names, ``DNSOverTLS=yes`` (strict: no silent fallback to plain DNS),
``Domains=~.`` so lookups go only to these servers and not also to the network's (resolved sends a
name to the best-matching routing domain, and the global ``~.`` matches everything), and
``LLMNR=no`` (another machine on the network can answer LLMNR for any name). mDNS stays as the
distro set it, for printers. ``dns-network`` removes the file.
"""

from __future__ import annotations

from pathlib import Path

from oyst_core.net_check import NetCheck

DROPIN = Path("/etc/systemd/resolved.conf.d/90-oysterav-dns.conf")
HEADER = "# Written by oysterAV (Security page > Firewall > Private DNS). Delete it to undo."
GROUP = "Privacy"
# name -> (label, servers as resolved writes them: ADDRESS#TLS-NAME)
PROVIDERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "quad9": (
        "Quad9",
        (
            "9.9.9.9#dns.quad9.net",
            "149.112.112.112#dns.quad9.net",
            "2620:fe::fe#dns.quad9.net",
            "2620:fe::9#dns.quad9.net",
        ),
    ),
    "mullvad": ("Mullvad", ("194.242.2.2#dns.mullvad.net", "2a07:e340::2#dns.mullvad.net")),
    "cloudflare": (
        "Cloudflare",
        (
            "1.1.1.1#cloudflare-dns.com",
            "1.0.0.1#cloudflare-dns.com",
            "2606:4700:4700::1111#cloudflare-dns.com",
            "2606:4700:4700::1001#cloudflare-dns.com",
        ),
    ),
}
FIXES = tuple(f"dns-{name}" for name in PROVIDERS) + ("dns-network",)


def dropin_text(provider: str) -> str:
    _label, servers = PROVIDERS[provider]
    return "\n".join(
        [
            HEADER,
            f"# provider: {provider}",
            "[Resolve]",
            "DNS=" + " ".join(servers),
            "DNSOverTLS=yes",
            "Domains=~.",
            "LLMNR=no",
            "",
        ]
    )


def current_provider(root: Path = Path("/")) -> str:
    """The provider oysterAV set ("" when its file isn't there or isn't its own)."""
    try:
        text = (root / DROPIN.relative_to("/")).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if not text.startswith(HEADER):
        return ""
    for line in text.splitlines():
        if line.startswith("# provider: "):
            name = line.split(": ", 1)[1].strip()
            return name if name in PROVIDERS else ""
    return ""


def resolved_in_use(root: Path = Path("/")) -> bool:
    """/etc/resolv.conf points at resolved's stub (127.0.0.53) or its own copy."""
    path = root / "etc/resolv.conf"
    try:
        target = str(path.readlink()) if path.is_symlink() else ""
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "systemd/resolve" in target or "nameserver 127.0.0.53" in text


def dns_checks(status: str | None, root: Path = Path("/")) -> list[NetCheck]:
    """Private DNS and LLMNR rows, from ``resolvectl status`` text."""
    if not resolved_in_use(root):
        return [
            NetCheck(
                "dns:private",
                GROUP,
                "Private DNS",
                "info",
                "This computer doesn't use systemd-resolved, so oysterAV can't set private DNS.",
            )
        ]
    text = status or ""
    provider = current_provider(root)
    dot = "+DNSOverTLS" in text or "DNSOverTLS setting: yes" in text
    if provider:
        row = NetCheck(
            "dns:private",
            GROUP,
            "Private DNS",
            "ok",
            f"Lookups go only to {PROVIDERS[provider][0]}, encrypted.",
        )
    elif dot:
        row = NetCheck("dns:private", GROUP, "Private DNS", "ok", "Lookups are encrypted.")
    else:
        row = NetCheck(
            "dns:private",
            GROUP,
            "Private DNS",
            "info",
            "Lookups go to your network's DNS unencrypted, so the network sees every site you "
            "visit.",
            "Pick a private DNS provider. Networks that block encrypted DNS (some Wi-Fi "
            "sign-in pages) then can't look names up until you switch back.",
        )
    out = [row]
    if "+LLMNR" in text:
        out.append(
            NetCheck(
                "dns:llmnr",
                GROUP,
                "LLMNR",
                "warn",
                "Any machine on the network can answer LLMNR name lookups, a classic way to "
                "steal sign-ins.",
                "Picking a private DNS provider turns it off.",
            )
        )
    return out


__all__ = [
    "DROPIN",
    "FIXES",
    "HEADER",
    "PROVIDERS",
    "current_provider",
    "dns_checks",
    "dropin_text",
    "resolved_in_use",
]
