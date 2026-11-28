"""The slot reaper: run by the digester supervisor under ONE slot's uid after every request (design 7.3, R2-B1).

    python -I -m relaybrain.digest_reaper <slot work dir>

Every process a worker leaves behind (a background fork, a double fork, a process that ignores SIGTERM, set itself
non-dumpable or started a new session) still runs under the slot's uid: the worker holds no capability, so it cannot
change uid. This process runs under that same uid and sends SIGKILL to every process it may signal, kill(-1), which
for an unprivileged process is exactly the processes of its own uid. It repeats until /proc shows no live process of
that uid but itself, then empties the slot's tmpfs (as the owner of every file in it) and prints one JSON line.

Exit 0 only when no live process of the uid remains and the directory is empty. Any other exit, or a timeout, makes
the supervisor retire the slot until the container restarts. The reaper refuses to run as root (kill(-1) as root
would signal every process in the namespace).
"""
from __future__ import annotations

import json
import os
import signal
import stat
import sys
import time

KILL_ROUNDS = 100
ROUND_PAUSE_SECONDS = 0.02


def _status_fields(pid: str) -> tuple[str, list[int]] | None:
    try:
        with open(f"/proc/{pid}/status", "rb") as fh:
            text = fh.read().decode("ascii", "replace")
    except OSError:
        return None
    state, uids = "", []
    for line in text.splitlines():
        if line.startswith("State:"):
            state = line.split()[1] if len(line.split()) > 1 else ""
        elif line.startswith("Uid:"):
            uids = [int(v) for v in line.split()[1:5]]
    return state, uids


def live_pids_of_uid(uid: int, exclude: frozenset[int] = frozenset()) -> list[int]:
    """Live (not zombie, not dead) processes whose real, effective, saved or filesystem uid is `uid`. Read from
    /proc/<pid>/status, not the owner of /proc/<pid>: a non-dumpable process's directory is owned by root."""
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit() or int(name) in exclude:
            continue
        fields = _status_fields(name)
        if fields is None:
            continue
        state, uids = fields
        if state in ("Z", "X"):
            continue
        if uid in uids:
            out.append(int(name))
    return sorted(out)


def kill_all_of_my_uid() -> list[int]:
    """SIGKILL every process of this uid but this one, until none is left or the rounds run out. Returns the
    survivors (empty on success)."""
    me = frozenset({os.getpid()})
    uid = os.getuid()
    survivors = live_pids_of_uid(uid, me)
    for _ in range(KILL_ROUNDS):
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        survivors = live_pids_of_uid(uid, me)
        if not survivors:
            return []
        time.sleep(ROUND_PAUSE_SECONDS)
    return survivors


SYSVIPC = (("shm", "shmid"), ("msg", "msqid"), ("sem", "semid"))
MQUEUE_DIR = "/dev/mqueue"
IPC_RMID = 0


def ipc_objects_of_uid(uid: int) -> list[str]:
    """System V shared memory, message queues and semaphores and POSIX message queues that `uid` owns or created.
    They live in the container's IPC namespace, not in a process or a directory, so they would survive a request:
    a worker could leave one for the next. Read from /proc/sysvipc and /dev/mqueue."""
    found = []
    for kind, id_column in SYSVIPC:
        try:
            with open(f"/proc/sysvipc/{kind}") as fh:
                header, *rows = fh.read().splitlines()
        except OSError:
            continue
        cols = header.split()
        for row in rows:
            values = dict(zip(cols, row.split()))
            if str(uid) in (values.get("uid"), values.get("cuid")):
                found.append(f"{kind}:{values[id_column]}")
    try:
        names = os.listdir(MQUEUE_DIR)
    except OSError:
        names = []
    for name in names:
        try:
            if os.lstat(os.path.join(MQUEUE_DIR, name)).st_uid == uid:
                found.append(f"mqueue:{name}")
        except OSError:
            pass
    return sorted(found)


def remove_ipc_objects() -> list[str]:
    """Remove every IPC object of this uid (as its owner or creator, which IPC_RMID and unlink allow); returns what
    is left."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    uid = os.getuid()
    for item in ipc_objects_of_uid(uid):
        kind, _, ident = item.partition(":")
        if kind == "shm":
            libc.shmctl(int(ident), IPC_RMID, None)
        elif kind == "msg":
            libc.msgctl(int(ident), IPC_RMID, None)
        elif kind == "sem":
            libc.semctl(int(ident), 0, IPC_RMID)
        elif kind == "mqueue":
            try:
                os.unlink(os.path.join(MQUEUE_DIR, ident))
            except OSError:
                pass
    return ipc_objects_of_uid(uid)


def _make_removable(path: str) -> None:
    for dirpath, dirnames, _files in os.walk(path, topdown=True):
        for name in dirnames:
            full = os.path.join(dirpath, name)
            try:
                if not os.path.islink(full):
                    os.chmod(full, stat.S_IRWXU)
            except OSError:
                pass


def wipe(slot_dir: str) -> list[str]:
    """Empty the slot directory (never the directory itself, which is the tmpfs mount point). Returns what is
    left (empty on success)."""
    try:
        os.chmod(slot_dir, stat.S_IRWXU)
    except OSError:
        pass
    _make_removable(slot_dir)
    for name in os.listdir(slot_dir):
        full = os.path.join(slot_dir, name)
        try:
            if os.path.isdir(full) and not os.path.islink(full):
                for dirpath, dirnames, files in os.walk(full, topdown=False):
                    for f in files:
                        os.unlink(os.path.join(dirpath, f))
                    for d in dirnames:
                        sub = os.path.join(dirpath, d)
                        if os.path.islink(sub):
                            os.unlink(sub)
                        else:
                            os.rmdir(sub)
                os.rmdir(full)
            else:
                os.unlink(full)
        except OSError:
            pass
    return sorted(os.listdir(slot_dir))


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        return 64
    if os.getuid() == 0 or os.geteuid() == 0:
        print(json.dumps({"refused": "root"}))
        return 2
    survivors = kill_all_of_my_uid()
    left = wipe(argv[0]) if not survivors else ["<not wiped: survivors>"]
    ipc = remove_ipc_objects() if not survivors else ["<not removed: survivors>"]
    # A process could only appear now if one survived above; check once more after the wipe.
    survivors = survivors or live_pids_of_uid(os.getuid(), frozenset({os.getpid()}))
    print(json.dumps({"survivors": survivors, "left": left, "ipc": ipc}, separators=(",", ":")))
    return 0 if not survivors and not left and not ipc else 3


if __name__ == "__main__":
    sys.exit(main())
