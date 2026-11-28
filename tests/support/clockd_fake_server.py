"""A synthetic relaybrain-clockd as its own process, for the container-level boot-wait test
(tests/test_container_images_live.py). It runs in a sidecar container and answers on a real Unix socket:

    python -I clockd_fake_server.py <socket path> <seconds until synchronized> [<primary address>]

`resolve` answers the fixture primary (tests/support/clockd_fixture.py), at the given address if one is given;
`begin` answers this kernel's boot id, the host's domain and a fresh inspection, with the host part "host_unavailable" until the given number of seconds has
passed and a synchronized helper sample after that (two samples of this process's monotonic clock, which is the
caller's when both containers are on one kernel with zero time-namespace offsets); `end` answers a fresh
inspection. When it first answers synchronized it writes CLOCK_MONOTONIC (ns) to `<socket dir>/synchronized-from`.
It checks nothing about its peers: it stands in for clockd's answers, not for its guards (tests/test_clockd.py)."""
import json
import os
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from support import clockd_fixture as cf  # noqa: E402
from relaybrain.foundation.postgres import clockd_protocol as p  # noqa: E402


def main(argv):
    path, delay = argv[1], float(argv[2])
    address = argv[3] if len(argv) > 3 else cf.ADDRESS
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    started = time.monotonic()
    marked = False
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o777)
    server.listen(16)
    sys.stdout.write(json.dumps({"listening": path}) + "\n")
    sys.stdout.flush()
    while True:
        connection, _ = server.accept()
        try:
            buffer = bytearray()
            deadline = time.monotonic() + 2
            request = p.receive(connection, deadline, buffer)
            if request.get("op") == "resolve":
                p.send(connection, {"v": 1, "ok": True, "op": "resolve", "container": cf.CONTAINER,
                                    "network": cf.NETWORK, "address": address}, deadline)
                continue
            synchronized = time.monotonic() - started >= delay
            if synchronized and not marked:
                Path(os.path.dirname(path), "synchronized-from").write_text(str(time.monotonic_ns()))
                marked = True
            host = cf.host_part() if synchronized else "host_unavailable"
            p.send(connection, {"v": 1, "ok": True, "op": "begin", "boot_id": boot, "domain": "host",
                                "peer_domain": "host", "host": host, "inspection": cf.inspection()}, deadline)
            request = p.receive(connection, deadline, buffer)
            p.send(connection, {"v": 1, "ok": True, "op": "end", "domain": "host", "peer_domain": "host",
                                "inspection": cf.inspection()}, deadline)
        except Exception:
            pass
        finally:
            connection.close()


if __name__ == "__main__":
    main(sys.argv)
