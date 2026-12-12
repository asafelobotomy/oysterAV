"""OpenSnitch in oysterAV: the wire reader, the read, the plans and the root helper's rule files."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest

from oyst_core import snitch_change, snitch_peek, snitch_view
from oyst_core import snitch_rules as sr
from oyst_core import snitch_wire as wire
from oyst_core.privileged import helper_snitch as hs
from tests.test_core import snitch_fake as fake

# ---- wire ---------------------------------------------------------------------------------------


def test_client_config_reads_rules_and_settings() -> None:
    got = wire.client_config(fake.client_config([fake.LOCALHOST, fake.CATCH_ALL]))
    assert json.loads(got["config"])["DefaultAction"] == "allow"
    assert [r["name"] for r in got["rules"]] == [
        "000-allow-localhost",
        "zz-oysterav-block-the-rest",
    ]
    assert got["rules"][0]["precedence"] is True
    assert got["rules"][1]["action"] == "deny"
    assert got["rules"][1]["operator"]["operand"] == "true"


def test_ping_reads_events_and_reply_echoes_the_id() -> None:
    req_id, stats = wire.ping_request(fake.ping(2**63 + 5, [fake.BLOCKED]))
    assert req_id == 2**63 + 5
    assert stats is not None
    assert stats["version"] == "1.7.2" and stats["connections"] == 7
    ev = stats["events"][0]
    assert ev["connection"]["path"] == "/usr/bin/python3.13"
    assert ev["connection"]["dst_port"] == 443
    assert ev["rule"]["name"] == "zz-oysterav-block-the-rest"
    assert wire.fields(wire.ping_reply(req_id)) == {1: [req_id]}


def test_ping_without_stats_and_bad_bytes() -> None:
    assert wire.ping_request(fake.num(1, 9)) == (9, None)
    with pytest.raises(wire.WireError):
        wire.fields(b"\x0a\x05ab")
    with pytest.raises(wire.WireError):
        wire.fields(b"\x0b")


# ---- peek's socket handling ---------------------------------------------------------------------


def test_socket_path_and_network_refused() -> None:
    assert snitch_peek.socket_path("unix:///tmp/osui.sock") == "/tmp/osui.sock"
    assert snitch_peek.socket_path("") == "/tmp/osui.sock"
    with pytest.raises(snitch_peek.PeekError) as err:
        snitch_peek.socket_path("127.0.0.1:50051")
    assert err.value.code == "network-ui"


def test_stale_socket_is_cleared_but_a_live_one_is_left(tmp_path: Path) -> None:
    path = str(tmp_path / "s.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    with pytest.raises(snitch_peek.PeekError) as err:
        snitch_peek._clear_stale(path)
    assert err.value.code == "ui-open"
    srv.close()
    snitch_peek._clear_stale(path)  # nobody listens now: removed
    assert not os.path.exists(path)
    (tmp_path / "plain").write_text("x")
    with pytest.raises(snitch_peek.PeekError):
        snitch_peek._clear_stale(str(tmp_path / "plain"))


def test_catch_echoes_config_and_answers_ping() -> None:
    catch = snitch_peek._Catch()
    cfg = fake.client_config([fake.MINE])
    assert catch.subscribe(cfg, None) == cfg
    assert catch.config is not None and catch.config["rules"][0]["name"] == "my-firefox"
    reply = catch.ping(fake.ping(77, [fake.BLOCKED]), None)
    assert wire.fields(reply) == {1: [77]}
    assert catch.pinged.is_set() and catch.stats is not None


# ---- the read -----------------------------------------------------------------------------------


@pytest.fixture
def daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A running OpenSnitch with `rules` and these recent connections; state in tmp_path."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    cfg = tmp_path / "default-config.json"
    cfg.write_text(json.dumps({"DefaultAction": "allow", "Server": {"Address": "unix:///tmp/x"}}))
    monkeypatch.setattr(sr, "CONFIG", cfg)
    monkeypatch.setattr(snitch_view, "read_config", lambda path=cfg: json.loads(cfg.read_text()))
    monkeypatch.setattr(snitch_view.shutil, "which", lambda _n: "/usr/bin/opensnitchd")
    monkeypatch.setattr(
        snitch_view, "_systemctl", lambda verb: "active" if verb == "is-active" else "enabled"
    )
    state: dict[str, Any] = {
        "rules": [fake.LOCALHOST, fake.MINE, fake.CLAUDE, fake.CATCH_ALL],
        "events": [fake.BLOCKED, fake.ALLOWED],
    }

    def peek(_address: str = "") -> dict[str, Any]:
        _id, stats = wire.ping_request(fake.ping(1, state["events"]))
        return {"config": wire.client_config(fake.client_config(state["rules"])), "stats": stats}

    monkeypatch.setattr(snitch_view, "peek", peek)
    return state


def test_overview_in_block_mode(daemon: dict[str, Any]) -> None:
    view = snitch_view.snitch_overview()
    assert view["active"] and view["mode"] == "block" and view["version"] == "1.7.2"
    assert [b["name"] for b in view["blocked"]] == ["python3.13"]
    assert view["blocked"][0]["to"] == "example.org"
    names = [r["name"] for r in view["rules"]]
    assert names[:2] == ["oysterav-allow-claude", "zz-oysterav-block-the-rest"]  # oysterAV's first
    states = {e["id"]: e["state"] for e in view["essentials"]}
    assert states["claude"] == "ok" and states["tailscale"] == "risk"


def test_blocked_rows_are_kept_between_reads(daemon: dict[str, Any]) -> None:
    snitch_view.snitch_overview()
    daemon["events"] = []
    again = snitch_view.snitch_overview()
    assert [b["app"] for b in again["blocked"]] == ["/usr/bin/python3.13"]
    daemon["events"] = [fake.BLOCKED]
    assert snitch_view.snitch_overview()["blocked"][0]["count"] == 2


def test_overview_watch_mode_and_read_problem(
    daemon: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon["rules"] = [fake.LOCALHOST]
    view = snitch_view.snitch_overview()
    assert view["mode"] == "watch"
    assert all(e["state"] == "ok" for e in view["essentials"])

    def busy(_a: str = "") -> dict[str, Any]:
        raise snitch_peek.PeekError("ui-open", "window open")

    monkeypatch.setattr(snitch_view, "peek", busy)
    view = snitch_view.snitch_overview()
    assert view["read"]["code"] == "ui-open"
    assert {e["state"] for e in view["essentials"]} == {"unknown"}


# ---- plans --------------------------------------------------------------------------------------


def test_block_plan_lists_essentials_and_rules_put_first(daemon: dict[str, Any]) -> None:
    daemon["rules"] = [fake.LOCALHOST, fake.MINE]
    plan = snitch_change.apps_change("mode-block", dry_run=True)
    labels = [c["label"] for c in plan["changes"]]
    assert "Allow Claude" in labels and "Let your rule my-firefox decide first" in labels
    assert labels[-1] == "Block every other app" and not plan["would_refuse"]


def test_plans_refuse_what_cant_happen(daemon: dict[str, Any]) -> None:
    assert snitch_change.apps_change("mode-block", dry_run=True)["would_refuse"]  # already
    assert snitch_change.apps_change("rule-off:nope", dry_run=True)["would_refuse"]
    assert snitch_change.apps_change("app-allow:/no/such/app", dry_run=True)["would_refuse"]
    assert snitch_change.apps_change("on", dry_run=True)["would_refuse"]
    assert snitch_change.apps_change("--confirm", dry_run=True)["would_refuse"]
    assert not snitch_change.apps_change("rule-off:my-firefox", dry_run=True)["would_refuse"]


# ---- the root helper's files --------------------------------------------------------------------


def _names(d: Path) -> list[str]:
    return sorted(p.stem for p in d.glob("*.json"))


def test_helper_block_mode_watch_mode_and_apps(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "my-firefox.json").write_text(
        json.dumps({"name": "my-firefox", "enabled": True, "action": "allow", "precedence": False})
    )
    run = lambda argv: (0, "")  # noqa: E731
    hs.run_snitch("snitch-mode-block", run, rules)
    assert sr.CATCH_ALL in _names(rules) and "oysterav-allow-claude" in _names(rules)
    assert json.loads((rules / "my-firefox.json").read_text())["precedence"] is True
    assert (rules / f"{sr.CATCH_ALL}.json").stat().st_mode & 0o777 == 0o600
    assert (rules / f"{sr.CATCH_ALL}.json").read_text().endswith("}\n\n")  # the reload nudge
    hs.run_snitch("snitch-mode-watch", run, rules)
    assert sr.CATCH_ALL not in _names(rules)

    app = tmp_path / "bin" / "tool"
    app.parent.mkdir()
    app.write_text("")
    hs.run_snitch(f"snitch-app-block:{app}", run, rules)
    blocked = f"oysterav-block-{sr.slug(str(app))}"
    assert json.loads((rules / f"{blocked}.json").read_text())["action"] == "deny"
    hs.run_snitch(f"snitch-app-allow:{app}", run, rules)
    assert blocked not in _names(rules)
    allowed = f"oysterav-allow-{sr.slug(str(app))}"
    hs.run_snitch(f"snitch-rule-off:{allowed}", run, rules)
    assert json.loads((rules / f"{allowed}.json").read_text())["enabled"] is False
    hs.run_snitch(f"snitch-rule-delete:{allowed}", run, rules)
    assert allowed not in _names(rules)


def test_helper_refuses_bad_changes(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    run = lambda argv: (0, "")  # noqa: E731
    for bad in ("snitch-rule-off:../x", "snitch-app-allow:relative", "snitch-nuke", "fw-defaults"):
        with pytest.raises(ValueError):
            hs.run_snitch(bad, run, rules)
    with pytest.raises(ValueError):
        hs.run_snitch("snitch-app-allow:/no/such/file", run, rules)
    with pytest.raises(ValueError):
        hs.run_snitch("snitch-rule-off:missing", run, rules)
    (rules / "link.json").symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(ValueError):
        hs.run_snitch("snitch-rule-off:link", run, rules)


def test_helper_turns_the_service(tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def run(argv: list[str]) -> tuple[int, str]:
        seen.append(argv)
        return 0, ""

    hs.run_snitch("snitch-on", run, tmp_path)
    hs.run_snitch("snitch-off", run, tmp_path)
    assert seen == [
        ["systemctl", "enable", "--now", "opensnitchd"],
        ["systemctl", "disable", "--now", "opensnitchd"],
    ]


def test_essential_rules_are_valid_regexps_and_match_known_apps() -> None:
    import re

    for eid in sr.ESSENTIALS:
        for rule in sr.essential_rules(eid):
            assert rule["precedence"] and rule["nolog"] and rule["action"] == "allow"
            for op in [rule["operator"], *rule["operator"]["list"]]:
                if op["type"] == "regexp":
                    re.compile(op["data"])
    check = {"operator": {"operand": "process.path", "type": "regexp"}}
    for eid, path in [
        ("claude", "/usr/lib/claude-desktop/claude-desktop"),
        ("tailscale", "/usr/bin/tailscaled"),
        ("network", "/usr/lib/systemd/systemd-resolved"),
        ("updates", "/usr/bin/pacman"),
        ("vpn", "/usr/bin/openvpn"),
    ]:
        check["operator"]["data"] = sr.ESSENTIALS[eid]["path"]
        assert sr.matches(check, path), (eid, path)
