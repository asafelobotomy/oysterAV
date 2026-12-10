"""0.20.0 privacy rows: retired DNS, what networks learn, announcing, browser packs, clock."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from oyst_core import browser_privacy as bp
from oyst_core import net_identity as nid
from oyst_core import net_quiet as nq
from oyst_core import private_dns as pdns
from oyst_core.net_privacy_plans import more_plan


def _put(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_retired_provider_warns_and_offers_a_new_one(tmp_path: Path) -> None:
    from oyst_core import net_privacy as npv

    _put(tmp_path / "etc/resolv.conf", "nameserver 127.0.0.53\n")
    _put(tmp_path / pdns.DROPIN.relative_to("/"), f"{pdns.HEADER}\n# provider: mullvad\n")
    assert pdns.current_provider(tmp_path) == "mullvad"
    rows = npv.privacy_checks(lambda argv: "", tmp_path)
    dns = rows[0]
    assert (dns.state, dns.action) == ("warn", "dns-quad9")
    assert "2 November 2026" in dns.detail
    assert "dns-mullvad" not in npv.FIXES and "dns-adguard" in npv.FIXES
    assert "AdGuard" in pdns.dropin_text("adguard") or "adguard" in pdns.dropin_text("adguard")


def test_identity_merges_files_in_networkmanagers_order(tmp_path: Path) -> None:
    _put(tmp_path / "usr/bin/NetworkManager", "")
    rows = {r.id: r for r in nid.identity_checks(tmp_path)}
    assert [rows[k].state for k in ("netid:mac", "netid:name", "netid:ipv6")] == ["info"] * 3
    assert rows["netid:ipv6"].action == "netid-on"
    _put(tmp_path / "usr/lib/NetworkManager/conf.d/20-x.conf", "[connection]\nipv6.ip6-privacy=0\n")
    _put(
        tmp_path / "etc/NetworkManager/conf.d/40-bindle-network.conf",
        "[connection]\nipv4.dhcp-send-hostname=false\nipv6.dhcp-send-hostname=false\n"
        "ipv6.ip6-privacy=2\n",
    )
    _put(
        tmp_path / "etc/NetworkManager/conf.d/50-bindle-mac.conf",
        "[device]\nwifi.scan-rand-mac-address=yes\n[connection-wifi]\nwifi.cloned-mac-address=stable\n",
    )
    rows = {r.id: r for r in nid.identity_checks(tmp_path)}
    assert all(r.state == "ok" for r in rows.values())
    assert all(r.action == "" for r in rows.values()), "nothing to offer when all is fine"
    _put(tmp_path / nid.DROPIN.relative_to("/"), nid.dropin_text())
    assert nid.identity_checks(tmp_path)[-1].action == "netid-off"
    assert "wifi.cloned-mac-address=stable" in nid.dropin_text()
    assert nid.identity_checks(tmp_path / "nothing") == []


def test_browser_packs_merge_and_undo_only_their_values(tmp_path: Path) -> None:
    text = json.dumps({"policies": {"DisableTelemetry": False, "Homepage": {"URL": "x"}}})
    on = bp.firefox_merge(text, "privacy", on=True)
    assert json.loads(on)["policies"]["DisableTelemetry"] is True
    off = json.loads(bp.firefox_merge(on, "privacy", on=False))["policies"]
    assert off == {"Homepage": {"URL": "x"}}
    kept = bp.firefox_merge(
        json.dumps({"policies": {"DisableTelemetry": False}}), "privacy", on=False
    )
    assert json.loads(kept)["policies"] == {"DisableTelemetry": False}, "not ours: left alone"
    with pytest.raises(ValueError):
        bp.firefox_merge("[1]", "dns", on=True)
    assert bp.pack_of("browser-dns-off") == ("dns", False)
    assert json.loads(bp.chromium_text("dns")) == {"DnsOverHttpsMode": "off"}


def test_browser_rows(tmp_path: Path) -> None:
    assert bp.browser_checks(True, tmp_path) == []
    _put(tmp_path / "usr/bin/firefox", "")
    rows = {r.id: r for r in bp.browser_checks(False, tmp_path)}
    assert set(rows) == {"browser:privacy"}, "no DNS row without private DNS"
    rows = {r.id: r for r in bp.browser_checks(True, tmp_path)}
    assert rows["browser:dns"].action == "browser-dns-on"
    assert rows["browser:privacy"].action == "browser-privacy-on"
    ff = tmp_path / "etc/firefox/policies/policies.json"
    _put(ff, bp.firefox_merge("", "dns", on=True))
    rows = {r.id: r for r in bp.browser_checks(False, tmp_path)}
    assert (rows["browser:dns"].state, rows["browser:dns"].action) == ("ok", "browser-dns-off")


def test_announce_and_clock(tmp_path: Path) -> None:
    assert nq.announce_check("", tmp_path) == []
    _put(tmp_path / "run/systemd/units/invocation:avahi-daemon.service", "")
    (row,) = nq.announce_check(
        "Link 2 (wlan0)\n  Protocols: +DefaultRoute +LLMNR +mDNS\n", tmp_path
    )
    assert row.action == "announce-off" and "Avahi and systemd-resolved" in row.detail
    _put(tmp_path / nq.DROPIN.relative_to("/"), nq.dropin_text(avahi_was_on=True))
    (row,) = nq.announce_check("", tmp_path)
    assert (row.state, row.action) == ("ok", "announce-on")
    assert nq.avahi_was_on(nq.dropin_text(avahi_was_on=True))
    assert not nq.avahi_was_on(nq.dropin_text(avahi_was_on=False))
    assert nq.time_check(tmp_path) == []
    _put(tmp_path / "run/systemd/units/invocation:systemd-timesyncd.service", "")
    assert nq.time_check(tmp_path)[0].state == "info"
    _put(tmp_path / "run/systemd/units/invocation:chronyd.service", "")
    _put(tmp_path / "etc/chrony.conf", "server time.cloudflare.com iburst nts\n")
    assert nq.time_check(tmp_path)[0].state == "ok"


def test_plans_for_the_new_fixes(tmp_path: Path) -> None:
    assert more_plan("netid-on", tmp_path)["would_refuse"]
    _put(tmp_path / "usr/bin/NetworkManager", "")
    assert not more_plan("netid-on", tmp_path)["would_refuse"]
    assert more_plan("netid-off", tmp_path)["would_refuse"]
    assert more_plan("announce-on", tmp_path)["would_refuse"]
    assert not more_plan("announce-off", tmp_path)["would_refuse"]
    assert more_plan("browser-dns-on", tmp_path)["would_refuse"]
    _put(tmp_path / "usr/bin/chromium", "")
    plan = more_plan("browser-privacy-on", tmp_path)
    assert plan["changes"][0]["label"] == "Make Chromium send no telemetry and block trackers"
    assert more_plan("browser-privacy-off", tmp_path)["would_refuse"]


def test_helper_writes_and_removes_only_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core import webrtc_policy as wr
    from oyst_core.privileged import helper_privacy_more as hm

    monkeypatch.setattr(nid, "DROPIN", tmp_path / "nm/50-oysterav-privacy.conf")
    monkeypatch.setattr(nq, "DROPIN", tmp_path / "resolved/91-oysterav-quiet.conf")
    monkeypatch.setattr(wr, "FIREFOX_POLICIES", tmp_path / "firefox/policies/policies.json")
    chromium = tmp_path / "etc/chromium/policies/managed"
    (tmp_path / "etc/chromium").mkdir(parents=True)
    monkeypatch.setattr(
        wr, "CHROMIUM_DIRS", (chromium, tmp_path / "etc/opt/chrome/policies/managed")
    )
    calls: list[list[str]] = []

    def run(argv: list[str]) -> tuple[int, str]:
        calls.append(argv)
        return (0, "enabled") if argv[:2] == ["systemctl", "is-enabled"] else (0, "")

    assert all(rc == 0 for _l, rc, _o in hm.run_more_fix("netid-on", run))
    assert nid.DROPIN.read_text().startswith(nid.HEADER)
    hm.run_more_fix("netid-off", run)
    assert not nid.DROPIN.exists()
    assert ["nmcli", "general", "reload", "conf"] in calls
    hm.run_more_fix("announce-off", run)
    assert nq.avahi_was_on(nq.DROPIN.read_text())
    assert ["systemctl", "disable", "--now", *nq.AVAHI_UNITS] in calls
    hm.run_more_fix("announce-on", run)
    assert not nq.DROPIN.exists() and ["systemctl", "enable", "--now", *nq.AVAHI_UNITS] in calls
    hm.run_more_fix("browser-privacy-on", run)
    assert (chromium / "oysterav-privacy.json").is_file()
    assert not (tmp_path / "etc/opt/chrome/policies/managed").exists(), "no Chrome: no folder"
    assert json.loads(wr.FIREFOX_POLICIES.read_text())["policies"]["DisableTelemetry"] is True
    hm.run_more_fix("browser-privacy-off", run)
    assert not (chromium / "oysterav-privacy.json").exists()
    assert json.loads(wr.FIREFOX_POLICIES.read_text())["policies"] == {}
    nid.DROPIN.write_text("someone else's\n")
    hm.run_more_fix("netid-off", run)
    assert nid.DROPIN.exists()
