"""The relaybrain-clockd wire protocol (D1 §3.1): the explicit translation/trust contract clock-collector.md requires.

One Unix stream socket, `<socket directory>/clockd.sock`, bind-mounted read-only into the API container only. One
connection carries exactly one exchange, then closes:

* resolve: `{"v":1,"op":"resolve"}` -> the one running PostgreSQL container that carries the installer's compose
  labels on the installer's compose network: `{"v":1,"ok":true,"op":"resolve","container":..,"network":..,
  "address":..}`. The API takes it once per process and pins it (§3.3).
* a primary sample: `{"v":1,"op":"begin","container":<pinned id>}` then, on the same connection, after the API ran
  primary_sql_receipt on its association connection, `{"v":1,"op":"end"}`. begin answers the host part (clockd's
  boot id and time-namespace links, the newest helper sample and the one before it) and a fresh inspection of the
  container; end answers a second fresh inspection.

Messages are one JSON object per line (LF), at most MAX_MESSAGE bytes, UTF-8, no duplicate keys. A refusal is
`{"v":1,"ok":false,"reason":<code>}` with a code from REASONS, never free text. Both ends check the peer's
SO_PEERCRED uid (the API: equal to the pinned clockd uid; clockd: equal to its own uid). Every value a peer sends is
validated here before use; a malformed message is ClockUnavailable, which invalidates the sample.
"""
import json
import re
import socket
import struct
import time
from .clock_collector import ClockUnavailable, require

VERSION = 1
SOCKET_NAME = "clockd.sock"
MAX_MESSAGE = 16384
# Refusal codes clockd may send. Anything else is a protocol error.
REASONS = frozenset(("bad_request", "peer_refused", "busy", "no_match", "several_matches", "outside_network",
                     "network_unresolved", "docker_unavailable", "account_refused", "own_domain", "peer_domain"))
# Reasons for a missing part of a begin/end answer (the "host" or "inspection" field is then this string).
PART_REASONS = frozenset(("host_unavailable", "inspection_failed"))
HEX64 = re.compile("[0-9a-f]{64}")
HEX32 = re.compile("[0-9a-f]{32}")
BOOT = re.compile("[0-9a-f-]{36}")
NS = re.compile(r"time:\[[0-9]{1,20}\]")
ADDRESS = re.compile("[0-9a-fA-F.:]{1,64}")
STARTTIME = re.compile("[0-9]{1,20}")
STARTED_AT = re.compile(r"[0-9TZ:.+-]{1,64}")
INSPECTION_KEYS = frozenset(("captured_ns", "id", "networks", "pid", "starttime", "started_at", "time_ns"))


class ClockdRefused(ClockUnavailable):
    """clockd answered a refusal with a named reason (REASONS)."""
    def __init__(self, reason):
        super().__init__("clockd refused: " + reason)
        self.reason = reason


def peer_uid(connection):
    """The connected peer's uid from SO_PEERCRED (struct ucred: pid, uid, gid)."""
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def _left(deadline):
    left = deadline - time.monotonic()
    require(left > 0)
    return left


def send(connection, message, deadline):
    data = (json.dumps(message, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    require(len(data) <= MAX_MESSAGE)
    try:
        while data:
            connection.settimeout(_left(deadline))
            sent = connection.send(data)
            require(sent > 0)
            data = data[sent:]
    except OSError:
        raise ClockUnavailable("clockd socket") from None


def _pairs(items):
    out = {}
    for key, value in items:
        require(key not in out)
        out[key] = value
    return out


def receive(connection, deadline, buffer):
    """One message. `buffer` (a bytearray) keeps bytes read past the line; a peer sends one message at a time, so
    anything left over is a protocol error that the caller checks with `require(not buffer)`."""
    try:
        while b"\n" not in buffer:
            require(len(buffer) < MAX_MESSAGE)
            connection.settimeout(_left(deadline))
            part = connection.recv(min(4096, MAX_MESSAGE - len(buffer)))
            require(bool(part))
            buffer.extend(part)
    except OSError:
        raise ClockUnavailable("clockd socket") from None
    line, _, rest = bytes(buffer).partition(b"\n")
    buffer[:] = rest
    require(len(line) < MAX_MESSAGE)
    try:
        message = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeDecodeError):
        raise ClockUnavailable("clockd message") from None
    require(type(message) is dict and type(message.get("v")) is int and message["v"] == VERSION)
    return message


def refusal(reason):
    require(reason in REASONS)
    return {"v": VERSION, "ok": False, "reason": reason}


def answer(message, op):
    """An answer to `op`: its fields, or ClockdRefused with the named reason."""
    require(type(message.get("ok")) is bool)
    if message["ok"] is False:
        require(set(message) == {"v", "ok", "reason"} and message["reason"] in REASONS)
        raise ClockdRefused(message["reason"])
    require(message.get("op") == op)
    return message


def check_inspection(value):
    """A container inspection as clockd sends it (begin and end)."""
    require(type(value) is dict and set(value) == INSPECTION_KEYS)
    require(type(value["captured_ns"]) is int and 0 <= value["captured_ns"] <= 2**63 - 1)
    require(type(value["id"]) is str and HEX64.fullmatch(value["id"]) is not None)
    networks = value["networks"]
    require(type(networks) is list and 1 <= len(networks) <= 16)
    for pair in networks:
        require(type(pair) is list and len(pair) == 2 and type(pair[0]) is str and type(pair[1]) is str)
        require(HEX64.fullmatch(pair[0]) is not None and ADDRESS.fullmatch(pair[1]) is not None)
    require(type(value["pid"]) is int and 0 < value["pid"] <= 2**22)
    require(type(value["starttime"]) is str and STARTTIME.fullmatch(value["starttime"]) is not None)
    require(type(value["started_at"]) is str and STARTED_AT.fullmatch(value["started_at"]) is not None)
    require(type(value["time_ns"]) is str and NS.fullmatch(value["time_ns"]) is not None)
    return value


def identity_of(inspection):
    """What must be equal across begin and end: everything except the capture time."""
    return tuple((key, tuple(map(tuple, inspection[key])) if key == "networks" else inspection[key])
                 for key in sorted(INSPECTION_KEYS - {"captured_ns"}))
