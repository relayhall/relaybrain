"""The ingest daemon's processing snapshot: what is queued, running, retrying and failed per pipeline, how fast the
daemon has been finishing work, when the queue should be empty, and what the store holds (relaybrain-pg-ingest).

The ingest login can read the job queue (rb_jobs), the revisions and the chunk and vector rows; the API's login can
read none of them directly. So the daemon writes a small JSON snapshot beside the CAS root (`<data>/status/
processing.json`, replaced atomically) and the statistics door reads that file for the estate view
(stats_door.processing_block). The snapshot carries counts, timings and item identities only: no title, no
reference path, no content, no credential.

Pipelines are named by the job's effect kind: `ingest/...` is the RelayHall Reports and Tasks source (`board`),
`notes/...` the native note index (`notes`), `documents/...` document digestion (`documents`).
"""
from __future__ import annotations

import collections
import datetime
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path

SCHEMA = 1
PIPELINES = ("board", "notes", "documents")
DEFAULT_SECONDS_PER_ITEM = {"board": 2.0, "notes": 2.0, "documents": 60.0}
WINDOW_SECONDS = 3600.0
MAX_ITEMS = 200
WRITE_EVERY_SECONDS = 5.0

QUEUE_SQL = (
    "SELECT CASE WHEN starts_with(o.effect_kind,'ingest/') THEN 'board'"
    " WHEN starts_with(o.effect_kind,'notes/') THEN 'notes'"
    " WHEN starts_with(o.effect_kind,'documents/') THEN 'documents' ELSE 'other' END AS pipeline,"
    " count(*) FILTER (WHERE j.state='ready' AND COALESCE(j.next_attempt_at,'-infinity')<=clock_timestamp())::integer AS queued,"
    " count(*) FILTER (WHERE j.state='ready' AND j.next_attempt_at>clock_timestamp())::integer AS retrying,"
    " count(*) FILTER (WHERE j.state='leased')::integer AS running,"
    " count(*) FILTER (WHERE j.state='dead')::integer AS failed,"
    " count(*) FILTER (WHERE j.state='done')::integer AS done,"
    " min(o.created_at) FILTER (WHERE j.state IN ('ready','leased')) AS oldest_pending"
    " FROM rb_jobs.jobs j JOIN rb_jobs.outbox o ON o.id=j.outbox_id GROUP BY 1"
)

# The current revision of every reference, with its chunk and vector counts (any generation: the store keeps one
# active generation, and a re-embedding catch-up shows as vectors arriving).
INVENTORY_SQL = (
    "WITH latest AS (SELECT DISTINCT ON (r.ref) r.id,r.ref,r.publication_version,r.created_at"
    " FROM rb_content.revisions r WHERE r.deployment_id=%s ORDER BY r.ref,r.publication_version DESC)"
    " SELECT l.ref,l.publication_version,l.created_at,"
    " (SELECT count(DISTINCT c.ordinal) FROM rb_model.chunks c WHERE c.deployment_id=%s AND c.revision_id=l.id)::integer AS chunks,"
    " (SELECT count(*) FROM rb_model.projections p WHERE p.deployment_id=%s AND p.revision_id=l.id"
    "  AND p.embedding IS NOT NULL)::integer AS vectors"
    " FROM latest l ORDER BY l.created_at DESC, l.ref"
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX32 = re.compile(r"[0-9a-f]{32}")


def classify(ref: str):
    """(kind, category, id) of a store reference, or None for a reference this snapshot does not name. The id never
    carries a path separator (the statistics door refuses any '/')."""
    if not isinstance(ref, str):
        return None
    for prefix, kind, category in (("relayhall/report/", "report", "relayhall:report"),
                                   ("relayhall/task/", "task", "relayhall:task")):
        if ref.startswith(prefix) and _UUID.fullmatch(ref[len(prefix):]):
            return kind, category, ref[len(prefix):]
    if ref.startswith("note/") and _HEX32.fullmatch(ref[5:]):
        return "note", "relaybrain:note", ref[5:]
    if ref.startswith("doc/"):
        rest = ref[4:]
        for suffix, category in ((".text", "relaybrain:document-text"),
                                 (".transcript", "relaybrain:document-transcript")):
            if rest.endswith(suffix):
                core = rest[:-len(suffix)]
                return ("document", category, core) if _HEX32.fullmatch(core) else None
        return ("document", "relaybrain:document", rest) if _HEX32.fullmatch(rest) else None
    return None


def _iso(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        value = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_path(cas_root) -> Path | None:
    return None if cas_root is None else Path(cas_root).parent / "status" / "processing.json"


class Throughput:
    """Rolling record of finished items per pipeline: (wall time, items, seconds spent) over the last hour."""

    def __init__(self, window: float = WINDOW_SECONDS, clock=time.time):
        self.window, self.clock = window, clock
        self.passes = {p: collections.deque() for p in PIPELINES}

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        if pipeline in self.passes and items > 0 and seconds >= 0:
            self.passes[pipeline].append((self.clock(), int(items), float(seconds)))
            self._trim(pipeline)

    def _trim(self, pipeline):
        cutoff = self.clock() - self.window
        q = self.passes[pipeline]
        while q and q[0][0] < cutoff:
            q.popleft()

    def completed(self, pipeline: str) -> int:
        self._trim(pipeline)
        return sum(n for _, n, _ in self.passes[pipeline])

    def seconds_per_item(self, pipeline: str) -> float:
        self._trim(pipeline)
        items = sum(n for _, n, _ in self.passes[pipeline])
        spent = sum(s for _, _, s in self.passes[pipeline])
        if items <= 0:
            return DEFAULT_SECONDS_PER_ITEM[pipeline]
        return max(spent / items, 0.05)


def eta_seconds(pipeline: str, pending: int, seconds_per_item: float, *, batch: int | None = None,
                poll_seconds: float | None = None) -> int:
    """Seconds until a pipeline's pending items are done: work time, plus the passes a batched source must wait for."""
    if pending <= 0:
        return 0
    eta = pending * seconds_per_item
    if batch and poll_seconds and pending > batch:
        eta += (math.ceil(pending / batch) - 1) * poll_seconds
    return int(math.ceil(eta))


def build_snapshot(queue_rows, inventory_rows, throughput: Throughput, *, now: float, board_cadence=None) -> dict:
    """The snapshot document from the two queries' rows (dicts) and the daemon's throughput record."""
    by_name = {r["pipeline"]: r for r in queue_rows}
    pipelines, total_eta, total_pending = [], 0, 0
    for name in PIPELINES:
        row = by_name.get(name) or {}
        queued, running, retrying = int(row.get("queued") or 0), int(row.get("running") or 0), int(row.get("retrying") or 0)
        pending = queued + running + retrying
        spi = throughput.seconds_per_item(name)
        cadence = board_cadence if name == "board" else None
        eta = eta_seconds(name, pending, spi, **(cadence or {}))
        total_eta = max(total_eta, eta)       # the pipelines run in one daemon loop, interleaved: the slowest bounds it
        total_pending += pending
        pipelines.append({
            "name": name, "queued": queued, "running": running, "retrying": retrying,
            "failed": int(row.get("failed") or 0), "done": int(row.get("done") or 0),
            "oldestPendingAt": _iso(row.get("oldest_pending")),
            "completedLastHour": throughput.completed(name),
            "secondsPerItem": round(spi, 2), "etaSeconds": eta,
        })
    categories, merged, total_chunks, total_vectors = {}, {}, 0, 0
    for row in inventory_rows:
        named = classify(row["ref"])
        if named is None:
            continue
        kind, category, ident = named
        chunks, vectors = int(row.get("chunks") or 0), int(row.get("vectors") or 0)
        c = categories.setdefault(category, {"category": category, "items": 0, "chunks": 0, "vectors": 0})
        c["items"] += 1
        c["chunks"] += chunks
        c["vectors"] += vectors
        total_chunks += chunks
        total_vectors += vectors
        # A document's derived text or transcript is its own revision but the same file: merged into one item.
        item = merged.get((kind, ident))
        updated = _iso(row.get("created_at"))
        if item is None:
            merged[(kind, ident)] = {"kind": kind, "id": ident, "version": int(row["publication_version"]),
                                     "updatedAt": updated, "chunks": chunks, "vectors": vectors}
        else:
            item["chunks"] += chunks
            item["vectors"] += vectors
            if updated and (item["updatedAt"] is None or updated > item["updatedAt"]):
                item["updatedAt"] = updated
    ordered = sorted(merged.values(), key=lambda i: (i["updatedAt"] or "", i["kind"], i["id"]), reverse=True)
    items = ordered[:MAX_ITEMS]
    return {
        "schema": SCHEMA,
        "updatedAt": _iso(now),
        "state": "working" if total_pending else "idle",
        "pending": total_pending,
        "etaSeconds": total_eta,
        "pipelines": pipelines,
        "inventory": {"items": len(merged), "chunks": total_chunks, "vectors": total_vectors,
                      "byCategory": sorted(categories.values(), key=lambda c: c["category"])},
        "items": items,
        "itemsTruncated": len(ordered) > len(items),
    }


def write_atomic(path: Path, document: dict) -> None:
    path.parent.mkdir(mode=0o750, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".processing-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class ProcessingStatus:
    """Owned by the ingest daemon: records pass timings and writes the snapshot every few seconds. The inventory
    (one row per reference) is re-read at most every INVENTORY_EVERY seconds, or at once after a pass finished work."""

    INVENTORY_EVERY = 30.0

    def __init__(self, connection, deployment_id: str, path, *, clock=time.time, every: float = WRITE_EVERY_SECONDS):
        self.connection, self.deployment_id, self.path = connection, deployment_id, Path(path)
        self.clock, self.every = clock, every
        self.throughput = Throughput(clock=clock)
        self.next_at = 0.0
        self.inventory_rows, self.inventory_at = [], None
        self.board_cadence = None

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        self.throughput.record(pipeline, items, seconds)

    def due(self) -> bool:
        return self.clock() >= self.next_at

    def write(self, *, force: bool = False) -> dict | None:
        if not force and not self.due():
            return None
        now = self.clock()
        self.next_at = now + self.every
        refresh = force or self.inventory_at is None or now - self.inventory_at >= self.INVENTORY_EVERY
        from psycopg.rows import dict_row
        with self.connection.transaction():
            with self.connection.cursor(row_factory=dict_row) as cursor:
                cursor.execute("SELECT set_config('statement_timeout','4000',true)")
                queue_rows = cursor.execute(QUEUE_SQL).fetchall()
                if refresh:
                    dep = self.deployment_id
                    self.inventory_rows = cursor.execute(INVENTORY_SQL, (dep, dep, dep)).fetchall()
                    self.inventory_at = now
        document = build_snapshot(queue_rows, self.inventory_rows, self.throughput, now=now,
                                  board_cadence=self.board_cadence)
        write_atomic(self.path, document)
        return document
