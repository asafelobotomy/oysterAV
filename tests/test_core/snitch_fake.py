"""Protobuf bytes shaped like what OpenSnitch's daemon sends its window, for the snitch tests."""

from __future__ import annotations

import json
from typing import Any


def _varint(n: int) -> bytes:
    out = bytearray()
    n &= 2**64 - 1
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def num(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value)


def blob(field: int, value: bytes | str) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    return _varint(field << 3 | 2) + _varint(len(raw)) + raw


def operator(op: dict[str, Any]) -> bytes:
    out = blob(1, op.get("type", "simple")) + blob(2, op["operand"]) + blob(3, op.get("data", ""))
    for item in op.get("list", []):
        out += blob(5, operator(item))
    return out


def rule(
    name: str, action: str, op: dict[str, Any], *, enabled: bool = True, first: bool = False
) -> bytes:
    return (
        blob(2, name)
        + num(4, int(enabled))
        + num(5, int(first))
        + blob(7, action)
        + blob(8, "always")
        + blob(9, operator(op))
    )


def client_config(rules: list[bytes], default_action: str = "allow") -> bytes:
    cfg = json.dumps({"DefaultAction": default_action, "Server": {"Address": "unix:///tmp/x"}})
    out = blob(2, "solon64") + blob(3, "6.18.0") + num(4, 1) + blob(5, cfg)
    for r in rules:
        out += blob(7, r)
    return out


def event(path: str, host: str, port: int, matched: bytes, nano: int) -> bytes:
    con = blob(1, "tcp") + blob(4, "1.1.1.1") + blob(5, host) + num(6, port) + num(7, 1000)
    con += num(8, 4242) + blob(9, path)
    return blob(1, "2026-12-12 00:35:27") + blob(2, con) + blob(3, matched) + num(4, nano)


def ping(req_id: int, events: list[bytes]) -> bytes:
    stats = blob(1, "1.7.2") + num(3, 188) + num(5, 7) + num(7, 3) + num(8, 4)
    for ev in events:
        stats += blob(17, ev)
    return num(1, req_id) + blob(2, stats)


CATCH_ALL = rule("zz-oysterav-block-the-rest", "deny", {"operand": "true"})
LOCALHOST = rule(
    "000-allow-localhost", "allow", {"operand": "dest.ip", "data": "127.0.0.1"}, first=True
)
MINE = rule("my-firefox", "allow", {"operand": "process.path", "data": "/usr/lib/firefox/firefox"})
CLAUDE = rule(
    "oysterav-allow-claude",
    "allow",
    {"type": "regexp", "operand": "process.path", "data": "^/usr/lib/claude-desktop/.*$"},
    first=True,
)
NANO = 1_797_035_727_864_554_394
BLOCKED = event("/usr/bin/python3.13", "example.org", 443, CATCH_ALL, NANO)
ALLOWED = event("/usr/bin/curl", "archlinux.org", 443, LOCALHOST, NANO - 5)
