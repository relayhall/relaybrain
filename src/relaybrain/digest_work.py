"""The digester worker: one process per request, started by the supervisor under the slot's own uid (design 7.3).

The supervisor execs `python -I -m relaybrain.digest_worker` with the request's single document descriptor as the
only extra descriptor, stdin and stdout as pipes, the slot's tmpfs as working directory and a minimal environment.
The worker reads the request line from stdin, sets its own resource limits BEFORE it reads one byte of the document,
runs the probe or the digest, writes one bounded JSON answer to stdout and exits. It never sees a socket, a path to
the document, the store or another request.

The order main() runs (read_request, apply_limits, handle, write_answer) is the contract: a test build of the worker
(the escape drill) replaces only `handle` and keeps the rest.
"""
from __future__ import annotations

import base64
import ctypes
import fcntl
import json
import os
import resource
import sys

from relaybrain import parsers

PROTOCOL_VERSION = 1
REQUEST_MAX_BYTES = 64 * 1024

PROBE_RLIMIT_AS_BYTES = 512 * 1024 * 1024  # 512 MiB (design 7.3)
DIGEST_RLIMIT_AS_BYTES = 1536 * 1024 * 1024  # 1.5 GiB (design 7.3)
WORK_TMPFS_MAX_BYTES = 256 * 1024 * 1024  # 256 MiB per slot (design 7.3)
WORKER_NPROC = 32  # processes of the slot uid (Tesseract needs one child); a fork bomb stops here
WORKER_NOFILE = 64

PROBE_ANSWER_MAX_BYTES = 16 * 1024  # 16 KiB (design 7.3)
DIGEST_TEXT_MAX_BYTES = parsers.PARSE_MAX_BYTES  # 16 MiB derived cap (design 7.3)
# The digest answer carries the text JSON-escaped; quotes, backslashes and control characters may double in size.
DIGEST_ANSWER_MAX_BYTES = 2 * DIGEST_TEXT_MAX_BYTES + 64 * 1024

PR_SET_NO_NEW_PRIVS = 38


def answer_cap(op: str) -> int:
    return PROBE_ANSWER_MAX_BYTES if op == "probe" else DIGEST_ANSWER_MAX_BYTES


def rlimit_as(op: str) -> int:
    return PROBE_RLIMIT_AS_BYTES if op == "probe" else DIGEST_RLIMIT_AS_BYTES


def read_request() -> dict:
    """The one request line the supervisor writes to stdin. It arrives only after the supervisor has finished
    placing this process (its cgroup, when one is configured), so nothing below runs before that.

    The worker first enters its slot's tmpfs (TMPDIR, set by the supervisor): the supervisor cannot chdir there
    itself, the directory is mode 0700 of the slot uid and the supervisor holds no CAP_DAC_OVERRIDE."""
    os.chdir(os.environ["TMPDIR"])
    raw =sys.stdin.buffer.readline(REQUEST_MAX_BYTES + 1)
    if len(raw) > REQUEST_MAX_BYTES:
        raise ValueError("request line too long")
    request = json.loads(raw.decode("utf-8"))
    if not isinstance(request, dict) or request.get("op") not in ("probe", "digest", "extract_audio", "extract_images"):
        raise ValueError("bad request")
    if not isinstance(request.get("fd"), int):
        raise ValueError("bad request")
    return request


def apply_limits(op: str) -> None:
    """Resource limits of this worker, set before the document is read. Each failure is fatal: a worker that
    cannot limit itself does not parse."""
    limit = rlimit_as(op)
    for res, value in ((resource.RLIMIT_AS, limit), (resource.RLIMIT_CORE, 0),
                       (resource.RLIMIT_FSIZE, WORK_TMPFS_MAX_BYTES), (resource.RLIMIT_NPROC, WORKER_NPROC),
                       (resource.RLIMIT_NOFILE, WORKER_NOFILE)):
        _soft, hard = resource.getrlimit(res)
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(res, (value, value))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")


def _refused(detail: str) -> dict:
    return {"status": "refused", "code": "inspection_failed", "detail": detail}


def handle(request: dict) -> dict:
    """Run one probe or digest over the request's descriptor. The answer carries no request id: the supervisor
    stamps it, so a worker cannot bind its answer to another request."""
    fd = int(request["fd"])
    op = request["op"]
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if (flags & os.O_ACCMODE) != os.O_RDONLY:
        return _refused("descriptor_not_rdonly")
    media_type = str(request.get("media_type", ""))
    if op == "probe":
        name = request.get("original_filename")
        return parsers.probe_document(fd, media_type, original_filename=str(name) if name is not None else None).to_dict()
    if op == "extract_audio":
        offset = float(request.get("offset_seconds", 0.0))
        duration = float(request.get("duration_seconds", parsers.AUDIO_SEGMENT_MAX_SECONDS))
        try:
            seg = parsers.extract_audio_segment(
                fd,
                media_type,
                offset_seconds=offset,
                duration_seconds=duration,
            )
        except TimeoutError:
            return {"status": "absent", "code": "timeout", "reason": "timeout", "detail": "ffmpeg_timeout"}
        except parsers.ParserUnavailable as exc:
            return {"status": "absent", "code": "parser-unavailable", "reason": "parser-unavailable", "detail": str(exc)}
        except ValueError as exc:
            return {"status": "absent", "code": "parse-error", "reason": "parse-error", "detail": str(exc)[:200]}
        return {
            "status": "ok",
            "code": None,
            "pcm_b64": base64.b64encode(seg.pcm).decode("ascii"),
            "sample_rate": seg.sample_rate,
            "channels": seg.channels,
            "sample_width_bytes": seg.sample_width_bytes,
            "duration_seconds": seg.duration_seconds,
            "eof": seg.eof,
        }
    if op == "extract_images":
        max_pages = int(request.get("max_pages", parsers.PNG_EXTRACT_DEFAULT_PAGES))
        only_blank = bool(request.get("only_blank_text", True))
        try:
            res = parsers.extract_sanitized_pngs(
                fd,
                media_type,
                max_pages=max_pages,
                only_blank_text=only_blank,
            )
        except TimeoutError:
            return {"status": "absent", "code": "timeout", "reason": "timeout", "detail": "image_extract_timeout"}
        except parsers.ParserUnavailable as exc:
            return {"status": "absent", "code": "parser-unavailable", "reason": "parser-unavailable", "detail": str(exc)}
        except ValueError as exc:
            return {"status": "absent", "code": "parse-error", "reason": "parse-error", "detail": str(exc)[:200]}
        if isinstance(res, parsers.Absent):
            return {"status": "absent", "code": res.reason, "reason": res.reason, "detail": res.detail}
        return {
            "status": "ok",
            "code": None,
            "pages": res.pages,
            "pngs_b64": [base64.b64encode(p).decode("ascii") for p in res.pngs],
            "truncated": res.truncated,
        }
    result = parsers.safe_parse(fd, media_type, ocr=bool(request.get("ocr", True)),
                                timeout_seconds=float(request.get("timeout", parsers.PARSE_DEFAULT_TIMEOUT_SECONDS)))
    if isinstance(result, parsers.Derived):
        return {"status": "ok", "code": None, "text": result.text, "pages": result.pages,
                "word_count": result.word_count, "enriched_by": result.enriched_by, "truncated": result.truncated}
    return {"status": "absent", "code": result.reason, "reason": result.reason, "detail": result.detail}


def encode_answer(op: str, answer: dict) -> bytes:
    raw = json.dumps(answer, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) <= answer_cap(op):
        return raw
    if op == "digest" and isinstance(answer.get("text"), str):
        text = answer["text"]
        while len(raw) > answer_cap(op) and text:
            text, _ = parsers.truncate_utf8(text, len(text.encode("utf-8")) // 2)
            raw = json.dumps({**answer, "text": text, "truncated": True}, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        if len(raw) <= answer_cap(op):
            return raw
    return json.dumps(_refused("answer_too_large"), separators=(",", ":")).encode("utf-8")


def write_answer(op: str, answer: dict) -> None:
    data = encode_answer(op, answer)
    out = sys.stdout.buffer
    out.write(data)
    out.flush()


CAPABILITY_SETS = ("CapEff", "CapPrm", "CapInh", "CapAmb")
EXIT_CAPABILITIES_HELD = 4


def capabilities_held() -> dict[str, str]:
    """The capability sets of this process that are not empty (effective, permitted, inheritable, ambient), from
    /proc/self/status. A set that cannot be read counts as held."""
    found = {name: "unreadable" for name in CAPABILITY_SETS}
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                key, _, value = line.partition(":")
                if key in found:
                    found[key] = value.strip()
    except OSError:
        return found
    held = {}
    for name, value in found.items():
        try:
            if int(value, 16) == 0:
                continue
        except ValueError:
            pass
        held[name] = value
    return held


def main(handler=None) -> int:
    """One request. `handler` replaces only `handle` (the escape drill's test build); the order is fixed: the
    capability check, the request line, the limits, the handling, one answer."""
    # FIRST act: a worker that holds any capability could change to another slot's uid (or the supervisor's) and
    # reach that slot's descriptor and tmpfs. It refuses before it reads the request or touches the descriptor.
    if capabilities_held():
        write_answer("probe", _refused("worker_holds_capabilities"))
        return EXIT_CAPABILITIES_HELD
    try:
        request = read_request()
    except Exception:
        return 2
    op = request["op"]
    try:
        apply_limits(op)
    except Exception:
        write_answer(op, _refused("limits_not_applied"))
        return 3
    try:
        answer = (handler or handle)(request)
    except MemoryError:
        answer = _refused("memory_limit")
    except Exception:
        answer = _refused("worker_error")
    write_answer(op, answer)
    return 0
