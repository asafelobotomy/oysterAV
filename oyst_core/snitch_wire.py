"""Just enough of the protobuf wire format to read what OpenSnitch's daemon sends its window.

OpenSnitch's daemon (opensnitchd) talks gRPC to a window ("UI") on ``unix:///tmp/osui.sock``
(``proto/ui.proto``, package ``protocol``). oysterAV only reads: ``ClientConfig`` (the daemon's
settings and every rule, sent on Subscribe) and ``Statistics`` (counters and the last connections,
sent on Ping). Decoding by hand keeps python-protobuf and generated code out of oysterAV; the field
numbers below are ui.proto's, unchanged from OpenSnitch 1.6 to 1.9.
"""

from __future__ import annotations

from typing import Any

Fields = dict[int, list[Any]]
MAX_DEPTH = 8


class WireError(ValueError):
    """The bytes aren't the protobuf message we expected."""


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise WireError("message ends inside a number")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
    raise WireError("number is too long")


def fields(buf: bytes) -> Fields:
    """Every field of one message: number -> values (ints, or bytes for strings and messages)."""
    out: Fields = {}
    pos = 0
    while pos < len(buf):
        key, pos = _varint(buf, pos)
        number, kind = key >> 3, key & 7
        value: Any
        if kind == 0:
            value, pos = _varint(buf, pos)
        elif kind == 2:
            size, pos = _varint(buf, pos)
            if pos + size > len(buf):
                raise WireError("message ends inside a field")
            value, pos = buf[pos : pos + size], pos + size
        elif kind == 1:
            value, pos = int.from_bytes(buf[pos : pos + 8], "little"), pos + 8
        elif kind == 5:
            value, pos = int.from_bytes(buf[pos : pos + 4], "little"), pos + 4
        else:
            raise WireError(f"unknown field type {kind}")
        out.setdefault(number, []).append(value)
    return out


def _text(f: Fields, number: int) -> str:
    raw = f.get(number, [b""])[-1]
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else ""


def _int(f: Fields, number: int) -> int:
    raw = f.get(number, [0])[-1]
    return raw if isinstance(raw, int) else 0


def operator(buf: bytes, depth: int = 0) -> dict[str, Any]:
    """Operator {type, operand, data, sensitive, list}."""
    if depth > MAX_DEPTH:
        raise WireError("rule is nested too deeply")
    f = fields(buf)
    return {
        "type": _text(f, 1),
        "operand": _text(f, 2),
        "data": _text(f, 3),
        "sensitive": bool(_int(f, 4)),
        "list": [operator(item, depth + 1) for item in f.get(5, []) if isinstance(item, bytes)],
    }


def rule(buf: bytes) -> dict[str, Any]:
    """Rule {name, description, enabled, precedence, nolog, action, duration, operator}."""
    f = fields(buf)
    op = f.get(9, [b""])[-1]
    return {
        "name": _text(f, 2),
        "description": _text(f, 3),
        "enabled": bool(_int(f, 4)),
        "precedence": bool(_int(f, 5)),
        "nolog": bool(_int(f, 6)),
        "action": _text(f, 7),
        "duration": _text(f, 8),
        "operator": operator(op) if isinstance(op, bytes) and op else {},
    }


def client_config(buf: bytes) -> dict[str, Any]:
    """ClientConfig: the daemon's version, settings (JSON text), rules and firewall state."""
    f = fields(buf)
    return {
        "version": _text(f, 3),
        "firewall_running": bool(_int(f, 4)),
        "config": _text(f, 5),
        "rules": [rule(item) for item in f.get(7, []) if isinstance(item, bytes)],
    }


def connection(buf: bytes) -> dict[str, Any]:
    f = fields(buf)
    return {
        "protocol": _text(f, 1),
        "dst_ip": _text(f, 4),
        "dst_host": _text(f, 5),
        "dst_port": _int(f, 6),
        "uid": _int(f, 7),
        "pid": _int(f, 8),
        "path": _text(f, 9),
    }


def event(buf: bytes) -> dict[str, Any]:
    """Event {time, connection, rule (the one that matched, or none), unixnano}."""
    f = fields(buf)
    con = f.get(2, [b""])[-1]
    matched = f.get(3, [b""])[-1]
    return {
        "time": _text(f, 1),
        "unixnano": _int(f, 4),
        "connection": connection(con) if isinstance(con, bytes) else {},
        "rule": rule(matched) if isinstance(matched, bytes) and matched else None,
    }


STAT_FIELDS = {
    "uptime": 3,
    "connections": 5,
    "accepted": 7,
    "dropped": 8,
    "rule_hits": 9,
    "rule_misses": 10,
}


def ping_request(buf: bytes) -> tuple[int, dict[str, Any] | None]:
    """PingRequest -> (id, Statistics as {version, counters, events} or None)."""
    f = fields(buf)
    raw = f.get(2, [b""])[-1]
    if not isinstance(raw, bytes) or not raw:
        return _int(f, 1), None
    s = fields(raw)
    stats: dict[str, Any] = {"version": _text(s, 1)}
    stats.update({name: _int(s, number) for name, number in STAT_FIELDS.items()})
    stats["events"] = [event(item) for item in s.get(17, []) if isinstance(item, bytes)]
    return _int(f, 1), stats


def ping_reply(request_id: int) -> bytes:
    """PingReply {id}: the daemon checks the id matches its request."""
    out = bytearray([0x08])
    value = request_id & (2**64 - 1)
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)
