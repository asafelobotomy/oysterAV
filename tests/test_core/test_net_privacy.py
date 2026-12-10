"""Private DNS, the WebRTC policy, VPN profile protection and their check-up rows and plans."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from oyst_core import net_privacy as npv
from oyst_core import private_dns as pdns
from oyst_core import vpn_protect as vp
from oyst_core import webrtc_policy as wr

NMCLI = (
    "Wired connection 1:0b3e1c2a-1111-4222-8333-444455556666:802-3-ethernet:enp3s0\n"
    "Work\\: office:6f1c2d3e-aaaa-4bbb-8ccc-dddd11112222:vpn:\n"
    "wg-home:11112222-3333-4444-8555-666677778888:wireguard:wg-home\n"
)


def _resolved(root: Path, provider: str = "") -> None:
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc/resolv.conf").write_text("nameserver 127.0.0.53\n")
    if provider:
        path = root / pdns.DROPIN.relative_to("/")
        path.parent.mkdir(parents=True)
        path.write_text(pdns.dropin_text(provider))


def test_dropin_is_strict_dot_for_every_name() -> None:
    text = pdns.dropin_text("quad9")
    assert text.startswith(pdns.HEADER)
    assert "DNS=9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net" in text
    for line in ("DNSOverTLS=yes", "Domains=~.", "LLMNR=no"):
        assert line in text.splitlines()


def test_current_provider_only_from_our_file(tmp_path: Path) -> None:
    _resolved(tmp_path, "adguard")
    assert pdns.current_provider(tmp_path) == "adguard"
    path = tmp_path / pdns.DROPIN.relative_to("/")
    path.write_text("[Resolve]\n# provider: adguard\n")
    assert pdns.current_provider(tmp_path) == ""


def test_dns_rows(tmp_path: Path) -> None:
    rows = pdns.dns_checks("", tmp_path)
    assert [(r.id, r.state) for r in rows] == [("dns:private", "info")]
    assert "doesn't use systemd-resolved" in rows[0].detail
    _resolved(tmp_path)
    status = "Link 2 (wlan0)\n  Protocols: +DefaultRoute +LLMNR -DNSOverTLS"
    rows = pdns.dns_checks(status, tmp_path)
    assert [(r.id, r.state) for r in rows] == [("dns:private", "info"), ("dns:llmnr", "warn")]
    _resolved(tmp_path, "cloudflare")
    rows = pdns.dns_checks("Global\n  Protocols: -LLMNR +DNSOverTLS", tmp_path)
    assert [(r.id, r.state) for r in rows] == [("dns:private", "ok")]
    assert "Cloudflare" in rows[0].detail


def test_privacy_rows_offer_the_right_dns_button(tmp_path: Path) -> None:
    _resolved(tmp_path)
    assert npv.privacy_checks(lambda argv: "", tmp_path)[0].action == "dns-quad9"
    _resolved(tmp_path, "quad9")
    assert npv.privacy_checks(lambda argv: "", tmp_path)[0].action == "dns-network"


def test_firefox_merge_keeps_other_policies() -> None:
    mine = json.dumps({"policies": {"DisableTelemetry": True, "Preferences": {"a.b": 1}}})
    on = json.loads(wr.firefox_merge(mine, on=True))
    assert on["policies"]["DisableTelemetry"] is True
    assert on["policies"]["Preferences"]["a.b"] == 1
    assert on["policies"]["Preferences"]["media.peerconnection.ice.no_host"]["Value"] is True
    off = json.loads(wr.firefox_merge(json.dumps(on), on=False))
    assert off == json.loads(mine)
    assert json.loads(wr.firefox_merge("", on=False)) == {"policies": {}}


@pytest.mark.parametrize("text", ["{not json", "[]", '{"policies": []}'])
def test_firefox_merge_leaves_odd_files_alone(text: str) -> None:
    with pytest.raises(ValueError):
        wr.firefox_merge(text, on=True)


def test_webrtc_row(tmp_path: Path) -> None:
    assert wr.webrtc_check(tmp_path) == []
    (tmp_path / "usr/bin").mkdir(parents=True)
    (tmp_path / "usr/bin/firefox").write_text("")
    rows = wr.webrtc_check(tmp_path)
    assert (rows[0].state, rows[0].action) == ("info", "webrtc-on")
    policy = tmp_path / wr.FIREFOX_POLICIES.relative_to("/")
    policy.parent.mkdir(parents=True)
    policy.write_text(wr.firefox_merge("", on=True))
    rows = wr.webrtc_check(tmp_path)
    assert (rows[0].state, rows[0].action) == ("ok", "webrtc-off")
    assert json.loads(wr.chromium_text()) == {"WebRtcIPHandling": "default_public_interface_only"}


def test_parse_connections_takes_vpns_only() -> None:
    conns = vp.parse_connections(NMCLI)
    assert [(c["name"], c["type"], c["active"]) for c in conns] == [
        ("Work: office", "vpn", False),
        ("wg-home", "wireguard", True),
    ]
    assert vp.parse_connections("x:not-a-uuid:vpn:\n") == []


@pytest.mark.parametrize(
    ("version", "ok"),
    [
        ("nmcli tool, version 1.48.10", False),
        ("nmcli tool, version 1.48.16", True),
        ("1.50.1", False),
        ("1.50.2-1", True),
        ("1.51.6", True),
        ("1.52.0", True),
        ("1.46.0", False),
        ("", False),
    ],
)
def test_route_table_needs_a_fixed_networkmanager(version: str, ok: bool) -> None:
    assert vp.route_table_honoured(vp.nm_version(version)) is ok


def test_protect_steps() -> None:
    conns = vp.parse_connections(NMCLI)
    steps = vp.protect_steps(conns, routes_ok=True, on=True)
    assert len(steps) == 3  # two profiles, and the WireGuard one that is on takes it at once
    argv = steps[0][1]
    assert argv[:4] == ["nmcli", "connection", "modify", conns[0]["uuid"]]
    assert "ipv4.dns-priority" in argv and "-1" in argv
    assert vp.RULE in argv and "ipv6.route-table" in argv
    assert steps[2] == ("Apply it to wg-home now", ["nmcli", "device", "reapply", "wg-home"])
    assert vp.is_reapply(steps[2][1]) and not vp.is_reapply(steps[0][1])
    old = vp.protect_steps(conns, routes_ok=False, on=True)
    assert vp.RULE not in old[0][1] and "its routes" not in old[0][0]
    undo = vp.protect_steps(conns, routes_ok=True, on=False)[0][1]
    assert undo[undo.index("ipv4.dns-priority") + 1] == "0"
    assert undo[undo.index("ipv4.routing-rules") + 1] == ""


def test_an_active_vpn_is_never_brought_up_again() -> None:
    """``nmcli connection up`` on a VPN that is on fails ("already active"): it made the whole fix
    fail after the profile was changed (oysterAV 0.12.2). Nothing is run for it now."""
    listing = NMCLI.replace(":vpn:\n", ":vpn:proton0\n")
    conns = vp.parse_connections(listing)
    steps = vp.protect_steps(conns, routes_ok=True, on=True)
    assert all(argv[1:3] != ["connection", "up"] for _, argv in steps)
    assert ("Work: office is on: turn it off and on again to apply this", []) in steps


def test_helper_vpn_fix_notes_instead_of_failing(capsys: pytest.CaptureFixture[str]) -> None:
    from oyst_core.privileged import helper_netfix as hn
    from oyst_core.privileged import helper_privacy as hp

    listing = NMCLI.replace(":vpn:\n", ":vpn:proton0\n")
    ran: list[list[str]] = []

    def run(argv: list[str]) -> tuple[int, str]:
        ran.append(argv)
        if argv[-1] == "show":
            return 0, listing
        if argv[1] == "--version":
            return 0, "nmcli tool, version 1.58.1-3"
        if vp.is_reapply(argv):
            return 4, "Error: Reapply failed"
        return 0, ""

    results = hp.run_privacy_fix("vpn-protect", run)
    assert [rc for _, rc, _ in results] == [0, 0, hp.NOTE, hp.NOTE]
    assert results[3][0] == "wg-home is on: turn it off and on again to apply this"
    assert not any(argv[1:3] == ["connection", "up"] for argv in ran)

    def modify_fails(argv: list[str]) -> tuple[int, str]:
        return (10, "Error: unknown connection") if "modify" in argv else run(argv)

    assert hp.run_privacy_fix("vpn-protect", modify_fails)[0][1] == 10
    hn._run, real = run, hn._run
    try:
        assert hn.run_net_fix(["vpn-protect"]) == 0
    finally:
        hn._run = real
    out = capsys.readouterr().out
    assert "note: Work: office is on: turn it off and on again to apply this" in out
    assert "FAILED" not in out


def test_run_net_fix_says_what_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_core import net_fix
    from oyst_core.privileged import helper
    from oyst_core.privileged.runner import CommandResult

    def answers(code: int, stdout: str) -> None:
        result = CommandResult(code, stdout, "")
        monkeypatch.setattr(helper, "run_privileged_helper", lambda *a, **k: result)

    monkeypatch.setattr("oyst_core.audit.SecurityAudit.log", lambda *a, **k: None)
    answers(2, "ok: Work: DNS only through the VPN\nFAILED: Apply it (Error: no such device)\n")
    res = net_fix.run_net_fix("vpn-protect")
    assert res["ok"] is False
    assert res["error"] == res["message"] == "This step failed: Apply it (Error: no such device)"
    answers(126, "")
    assert "code 126" in net_fix.run_net_fix("vpn-protect")["error"]
    note = "Work is on: turn it off and on again to apply this"
    answers(0, f"ok: Work: DNS only through the VPN\nnote: {note}\n")
    res = net_fix.run_net_fix("vpn-protect")
    assert res["ok"] and res["message"].endswith(note + ".")
    assert res["notes"] == [note + "."]


def test_protect_row() -> None:
    def run(priority: str):
        def inner(argv: list[str]) -> str:
            return NMCLI if argv[-1] == "show" else priority + "\n"

        return inner

    assert vp.protect_check(lambda argv: "") == []
    row = vp.protect_check(run("0"))[0]
    assert (row.state, row.action) == ("info", "vpn-protect")
    assert "Work: office, wg-home" in row.detail
    row = vp.protect_check(run("-1"))[0]
    assert (row.state, row.action) == ("ok", "vpn-unprotect")


def test_plans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert npv.privacy_plan("dns-quad9", tmp_path)["would_refuse"]
    _resolved(tmp_path)
    plan = npv.privacy_plan("dns-adguard", tmp_path)
    assert not plan["would_refuse"]
    assert plan["changes"][0]["label"].startswith("Send lookups only to AdGuard")
    assert npv.privacy_plan("dns-network", tmp_path)["would_refuse"]
    assert npv.privacy_plan("webrtc-on", tmp_path)["would_refuse"]
    assert npv.privacy_plan("killswitch-off", tmp_path)["would_refuse"]
    plan = npv.privacy_plan("killswitch-on", tmp_path)
    assert "sign-in page" in plan["summary"] and len(plan["changes"]) == 4
    monkeypatch.setattr(npv, "_vpn_conns", lambda: [])
    assert npv.privacy_plan("vpn-protect", tmp_path)["would_refuse"]
    monkeypatch.setattr(npv, "_vpn_conns", lambda: vp.parse_connections(NMCLI))
    plan = npv.privacy_plan("vpn-protect", tmp_path)
    assert [c["label"] for c in plan["changes"]][-1].startswith("Apply it to wg-home now")
    assert set(npv.DONE) == set(npv.FIXES)
