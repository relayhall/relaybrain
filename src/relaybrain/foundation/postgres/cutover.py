"""Segmented SQLite control archive & chain-custody verification for PG cutover (Wave A4 / 0027)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid

MODES = ("prefix", "retire")
EVENT_KINDS = frozenset(("control", "access", "write"))
SCHEMA_VERSIONS = frozenset((1, 2))


class CutoverRefused(Exception):
    """Archive cutover precondition, chain integrity, or quiesce check failed."""


def _safe_file(path: str | Path) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise CutoverRefused("invalid sqlite control path")
    p = Path(raw)
    if ".." in p.parts:
        raise CutoverRefused("sqlite path traversal refused")
    try:
        st = os.lstat(p)
    except OSError as error:
        raise CutoverRefused(f"sqlite control path unreadable: {error}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CutoverRefused("sqlite control path must be a regular non-symlink file")
    return p


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_verified_sqlite_control(sqlite_path: str | Path, *, checkpoint_truncate: bool = False) -> dict:
    """Open SQLite `control.db`, optionally quiesce-checkpoint WAL, verify hash chain & load rows."""
    p = _safe_file(sqlite_path)
    if checkpoint_truncate:
        try:
            conn = sqlite3.connect(str(p), timeout=1.0, isolation_level=None)
        except sqlite3.Error as error:
            raise CutoverRefused(f"cannot open sqlite control db: {error}") from None
        try:
            conn.execute("PRAGMA busy_timeout = 1000")
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("COMMIT")
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            except sqlite3.Error as error:
                raise CutoverRefused(f"sqlite control database is not quiesced: {error}") from None
            if row is not None and row[0] != 0:
                raise CutoverRefused("sqlite control database has active WAL readers/writers")
        finally:
            conn.close()

    file_sha256 = _sha256_file(p)
    uri = p.resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error as error:
        raise CutoverRefused(f"cannot open sqlite control db read-only: {error}") from None
    try:
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "events" not in tables:
            raise CutoverRefused("sqlite control database lacks events table")
        raw_events = conn.execute("SELECT seq, body, previous, digest FROM events ORDER BY seq ASC").fetchall()
        events = []
        expected_seq = 1
        prev_digest = ""
        for ev in raw_events:
            seq = ev["seq"]
            body = ev["body"]
            previous = ev["previous"]
            digest = ev["digest"]
            if type(seq) is not int or seq != expected_seq:
                raise CutoverRefused(f"sqlite event sequence gap at {seq!r} (expected {expected_seq})")
            if not isinstance(body, str) or not isinstance(previous, str) or not isinstance(digest, str):
                raise CutoverRefused(f"sqlite event malformed types at seq {seq}")
            if seq == 1 and previous != "":
                raise CutoverRefused("sqlite genesis event previous digest must be empty")
            if seq > 1 and previous != prev_digest:
                raise CutoverRefused(f"sqlite event chain mismatch at seq {seq}")
            computed = hashlib.sha256((previous + body).encode("utf-8")).hexdigest()
            if computed != digest:
                raise CutoverRefused(f"sqlite event digest mismatch at seq {seq}")
            try:
                parsed = json.loads(body)
            except ValueError:
                raise CutoverRefused(f"sqlite event invalid JSON at seq {seq}") from None
            if (
                not isinstance(parsed, dict)
                or parsed.get("kind") not in EVENT_KINDS
                or type(parsed.get("schema_version")) is not int
                or parsed.get("schema_version") not in SCHEMA_VERSIONS
            ):
                raise CutoverRefused(f"sqlite event unsupported kind/schema at seq {seq}")
            events.append((seq, body, previous, digest))
            prev_digest = digest
            expected_seq += 1

        proposals = []
        if "write_proposals" in tables:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(write_proposals)").fetchall()]
            for prow in conn.execute("SELECT * FROM write_proposals").fetchall():
                proposals.append({col: prow[col] for col in cols})
        return {
            "sqlite_sha256": file_sha256,
            "events": events,
            "proposals": proposals,
            "head_digest": prev_digest,
            "max_seq": len(events),
        }
    finally:
        conn.close()


def archive_sqlite_control(
    sqlite_path: str | Path,
    pg_conn,
    deployment_id: str,
    *,
    mode: str = "prefix",
    include_proposals: bool = True,
) -> dict:
    """Archive legacy SQLite `events` (and `write_proposals` on `retire`) into `rb_archive` in segments."""
    if mode not in MODES:
        raise CutoverRefused("mode must be 'prefix' or 'retire'")
    try:
        dep = str(uuid.UUID(str(deployment_id)))
    except (ValueError, TypeError):
        raise CutoverRefused("invalid deployment UUID") from None

    snap = read_verified_sqlite_control(sqlite_path, checkpoint_truncate=(mode == "retire"))
    events = snap["events"]
    proposals = snap["proposals"]
    sqlite_sha = snap["sqlite_sha256"]

    with pg_conn.transaction():
        cur = pg_conn.cursor()
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"rb_archive:{dep}",))
        manifests = cur.execute(
            "SELECT segment_no, mode, from_seq, to_seq, event_count, head_digest, retired"
            " FROM rb_archive.cutover_manifests WHERE deployment_id=%s ORDER BY segment_no ASC",
            (dep,),
        ).fetchall()
        for m in manifests:
            if bool(m[6]):
                raise CutoverRefused("archive already retired for deployment")
        if manifests:
            last = manifests[-1]
            next_seg = int(last[0]) + 1
            sealed_to = int(last[3])
            sealed_head = str(last[5])
            if snap["max_seq"] < sealed_to:
                raise CutoverRefused("sqlite control db rolled back behind sealed manifest")
            if sealed_to > 0 and events[sealed_to - 1][3] != sealed_head:
                raise CutoverRefused("sqlite event prefix diverges from sealed manifest")
        else:
            next_seg = 1
            sealed_to = 0
            sealed_head = ""

        delta = [ev for ev in events if ev[0] > sealed_to]
        if mode == "prefix" and not delta:
            return {
                "ok": True,
                "noop": True,
                "deployment_id": dep,
                "mode": mode,
                "segment_no": manifests[-1][0] if manifests else 0,
                "from_seq": 0,
                "to_seq": sealed_to,
                "event_count": 0,
                "head_digest": sealed_head,
                "sqlite_control_sha256": sqlite_sha,
                "retired": False,
            }

        for seq, body, previous, digest in delta:
            cur.execute(
                "INSERT INTO rb_archive.legacy_sqlite_events"
                "(deployment_id, segment_no, seq, body, previous_digest, digest)"
                " VALUES (%s, %s, %s, %s, %s, %s)",
                (dep, next_seg, seq, body, previous, digest),
            )

        archived_proposals = 0
        if mode == "retire" and include_proposals and proposals:
            for pr in proposals:
                cur.execute(
                    "INSERT INTO rb_archive.legacy_sqlite_write_proposals("
                    "deployment_id, segment_no, id, sub, account, op, kf_preview_id, kf_path, kf_path_sha256,"
                    " target_cid, task, project, expected_revision, content_sha256, basis_json, basis_kind,"
                    " digest, status, expires, committed, result_json, created"
                    ") VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        dep,
                        next_seg,
                        pr["id"],
                        pr.get("sub"),
                        pr.get("account"),
                        pr.get("op"),
                        pr.get("kf_preview_id"),
                        pr.get("kf_path"),
                        pr.get("kf_path_sha256"),
                        pr.get("target_cid"),
                        pr.get("task"),
                        pr.get("project"),
                        pr.get("expected_revision"),
                        pr.get("content_sha256"),
                        pr.get("basis_json"),
                        pr.get("basis_kind"),
                        pr.get("digest"),
                        pr.get("status"),
                        pr.get("expires"),
                        pr.get("committed"),
                        pr.get("result_json"),
                        pr.get("created"),
                    ),
                )
                archived_proposals += 1

        if delta:
            from_seq = delta[0][0]
            to_seq = delta[-1][0]
            head_digest = delta[-1][3]
            count = len(delta)
        else:
            from_seq = sealed_to
            to_seq = sealed_to
            head_digest = sealed_head
            count = 0

        retired = mode == "retire"
        cur.execute(
            "INSERT INTO rb_archive.cutover_manifests("
            "deployment_id, segment_no, mode, from_seq, to_seq, event_count, head_digest,"
            " sqlite_control_sha256, retired"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (dep, next_seg, mode, from_seq, to_seq, count, head_digest, sqlite_sha, retired),
        )
    return {
        "ok": True,
        "noop": False,
        "deployment_id": dep,
        "mode": mode,
        "segment_no": next_seg,
        "from_seq": from_seq,
        "to_seq": to_seq,
        "event_count": count,
        "proposals_archived": archived_proposals,
        "head_digest": head_digest,
        "sqlite_control_sha256": sqlite_sha,
        "retired": retired,
    }
