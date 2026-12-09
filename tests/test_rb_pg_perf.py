"""Performance, concurrency admission, and parity tests for RB-PG-PERF."""

import unittest.mock as _s0b_mock
from relaybrain.foundation.postgres import native as _s0b_native
import asyncio
import collections
import contextlib
import json
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

from relaybrain import notes_door, stats_door
from relaybrain.drivers import fabric, vault_notes as vn
from relaybrain.foundation.postgres import (
    access_encoding as enc,
    access_release as rel,
    final_access as fa,
    native as pg_native,
)
from relaybrain.foundation.postgres.channel_samples import ChannelSamples
from relaybrain.foundation.postgres.protocols import Deployment, PrefilterScope
from relaybrain.runtime_pg import Pools
from relaybrain.security import Guardian, admits

DEP = "00000000-0000-0000-0000-000000000001"
CHAIN = "00000000-0000-0000-0000-000000000002"
COMP_SHARED = "00000000-0000-0000-0000-000000000010"
COMP_PUBLIC = "00000000-0000-0000-0000-000000000011"
COMP_PROJ = "00000000-0000-0000-0000-000000000012"
COMP_SRC = "00000000-0000-0000-0000-000000000013"
PROJ_UUID = "11111111-1111-1111-1111-111111111111"
COMP_P1 = "00000000-0000-0000-0000-000000000014"
GRP_UUID = "22222222-2222-2222-2222-222222222222"
COMP_G1 = "00000000-0000-0000-0000-000000000015"
COMP_PRIV = "00000000-0000-0000-0000-000000000016"


class _StubIdentity:
    entries = [("acct-1", "actor-1", "knowledge/users/alice/")]

    def for_path(self, path):
        if path.startswith("knowledge/users/alice/"):
            return self.entries[0]
        return None


class _StubDriver:
    ref_prefix = "kf:"
    deployment = DEP
    base_ids = {
        "shared": COMP_SHARED,
        "public": COMP_PUBLIC,
        "projects": COMP_PROJ,
        "sources": COMP_SRC,
    }
    identity = _StubIdentity()

    def __init__(self, index, *, full=True):
        self._index = index
        self._full = full
        self._local = threading.local()
        self.notes = vn.VaultNotes(self, self._Keeper(index), deadline_seconds=5.0)

    class _Keeper:
        def __init__(self, index):
            self._idx = index

        def current(self):
            return self._idx

    @contextlib.contextmanager
    def lookup_snapshot(self):
        if getattr(self._local, "lookup_map", None) is not None:
            yield
            return
        self._local.lookup_map = {
            ("project", PROJ_UUID): (COMP_P1, "Project One"),
            ("group", GRP_UUID): (COMP_G1, "Group One"),
            ("personal", "acct-1"): (COMP_PRIV, "Alice"),
        }
        try:
            yield
        finally:
            self._local.lookup_map = None

    def _lookup(self, kind, stable_id):
        snap = getattr(self._local, "lookup_map", None)
        if snap is not None:
            return snap.get((kind, stable_id))
        if kind == "project" and stable_id == PROJ_UUID:
            return (COMP_P1, "Project One")
        if kind == "group" and stable_id == GRP_UUID:
            return (COMP_G1, "Group One")
        if kind == "personal" and stable_id == "acct-1":
            return (COMP_PRIV, "Alice")
        return None

    def _owns(self, scope, acct):
        return acct == "acct-1" and COMP_PRIV in getattr(scope, "owned", frozenset())

    def full_reader(self, scope):
        return self._full

    def active_compartments(self):
        return {
            COMP_SHARED: ("shared", "Shared"),
            COMP_PUBLIC: ("public", "Public"),
            COMP_PROJ: ("projects", "Projects"),
            COMP_SRC: ("sources", "Sources"),
            COMP_P1: ("project", "Project One"),
            COMP_G1: ("group", "Group One"),
            COMP_PRIV: ("personal", "Alice"),
        }

    def read_note(self, ref, scope, deadline):
        cid = COMP_P1 if ref == fabric.note_ref("knowledge/shared/moc-p1.md") else COMP_SHARED
        return (
            {
                "compartment": cid,
                "owner_only": False,
                "kind": "docs",
                "category": "kf:shared",
                "title": "Note " + ref,
                "label": "Project One" if cid == COMP_P1 else "Shared",
                "snippet": "Snippet",
            },
            {},
            "body",
        )

    def note_exists(self, path, deadline):
        return False


class _Scope(frozenset):
    def __new__(cls, items, owned=()):
        s = super().__new__(cls, items)
        s.owned = frozenset(owned)
        return s


_LEGACY_MOC_PATHS = frozenset({"knowledge/shared/moc-cb-00301.md"})


def _reference_list_and_group(notes_obj, index, scope, f, reader_full, r, *, cb_moc_paths=_LEGACY_MOC_PATHS):
    """Exact pre-optimization VaultNotes.list & _grouped_list reference for byte-parity assertions."""
    order = r.get("order", "title")
    compartment = r.get("compartment_id")
    note_type = r.get("note_type")
    group = r.get("group") if "group" in r else None
    after = r.get("after")
    if after is not None:
        after = tuple(json.loads(after))

    if group is None:
        def key(node):
            ref = fabric.note_ref(node.path)
            if order == "path":
                return ("", ref)
            return ((vn.TOPIC_HUB if vn.is_hub(node.path) and not reader_full else node.title).casefold(), ref)

        page, lookahead = [], False
        with notes_obj.driver.lookup_snapshot():
            for node in sorted(index.nodes.values(), key=key):
                k = key(node)
                if after is not None and k <= after:
                    continue
                if note_type is not None and node.type != note_type:
                    continue
                cid = notes_obj.index_compartment(node, scope, reader_full, f)
                if cid is None or (compartment is not None and cid != compartment):
                    continue
                if len(page) == vn.PAGE:
                    lookahead = True
                    break
                page.append((node.path, cid, k))
        budget = vn._Budget(time.monotonic() + notes_obj.deadline_seconds)
        confirmed = notes_obj._confirm_page(page, scope, f, budget)
        out, partial = [], False
        for (path, _cid, _k), got in zip(page, confirmed):
            if got is None:
                partial = True
                continue
            out.append({**notes_obj.node_out(path, got, reader_full), "snippet": notes_obj.snippet_out(path, got, reader_full)})
        res = {"protocol_version": 2, "status": "list", "notes": out, "truncated": lookahead, "retrieval": budget.retrieval(partial)}
        if lookahead:
            res["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
        return res, [x["ref"] for x in out]

    found, admitted_notes, admitted_meta = {}, [], {}
    with notes_obj.driver.lookup_snapshot():
        for node in index.nodes.values():
            cid = notes_obj.index_compartment(node, scope, reader_full, f)
            found[node.path] = cid
            if len(fabric.note_ref(node.path)) > vn.MAX_REF:
                continue
            if note_type is not None and node.type != note_type:
                continue
            if cid is None or (compartment is not None and cid != compartment):
                continue
            cat = notes_obj.node_category(node)
            if cat is None:
                continue
            admitted_notes.append((node, cid, cat))
            admitted_meta[node.path] = (node, cid, cat)

        if group in ("compartment", "category"):
            active = notes_obj.driver.active_compartments() if group == "compartment" else None
            comp_cats, counts, guards, note_to_cids = {}, {}, {}, {}
            for node, cid, cat in admitted_notes:
                if group == "compartment" and cid not in active:
                    continue
                cluster_id = ("cluster:compartment:" + cid) if group == "compartment" else ("cluster:category:" + cat)
                if group == "compartment":
                    comp_cats.setdefault(cid, set()).add(cat)
                extra_pid = notes_obj._project(node.project) if node.project is not None else None
                contrib = (cid, cat == fabric.PRIVATE_CATEGORY, bool(node.path in cb_moc_paths and vn.is_moc(node.path)), extra_pid)
                guards.setdefault(cluster_id, set()).add(contrib)
                c = counts.setdefault(cluster_id, [0, 0, 0])
                c[0] += 1
                if vn.is_document_node(node.path, cat):
                    c[1] += 1
                if vn.is_curator(node.path):
                    c[2] += 1
                note_to_cids[node.path] = (cluster_id,)
            all_clusters = []
            if group == "compartment":
                for cid, cats in comp_cats.items():
                    cluster_id = "cluster:compartment:" + cid
                    _kind, raw_label = active[cid]
                    cat = next(iter(cats)) if len(cats) == 1 else None
                    c = counts[cluster_id]
                    all_clusters.append({
                        "clusterId": cluster_id, "kind": "compartment", "label": vn.clean_label(raw_label, cid),
                        "category": cat, "compartment": cid, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                    })
            else:
                for cluster_id, c in counts.items():
                    cat = cluster_id[len("cluster:category:"):]
                    all_clusters.append({
                        "clusterId": cluster_id, "kind": "category",
                        "label": vn.clean_label(vn.CATEGORY_LABELS.get(cat, cat), cat),
                        "category": cat, "compartment": None, "noteCount": c[0], "documentCount": c[1], "mocCount": c[2],
                    })
            sort_key = (lambda c: c["clusterId"]) if order == "path" else (lambda c: (c["label"].casefold(), c["clusterId"]))
            all_clusters.sort(key=sort_key)
            truncated_clusters = len(all_clusters) > vn.MAX_CLUSTERS
            clusters = all_clusters[:vn.MAX_CLUSTERS]
            res = {
                "protocol_version": 2, "status": "list", "clusters": clusters, "truncatedClusters": truncated_clusters,
                "notes": [], "truncated": False, "retrieval": dict(vn.COMPLETE),
            }
            if index.complete:
                orphan_count, cluster_edges = notes_obj._cluster_galaxy(
                    index, scope, reader_full, f, found, admitted_notes, clusters, note_to_cids, has_custom_ic=True,
                )
                res["orphanCount"] = orphan_count
                res["clusterEdges"] = cluster_edges
            return res, []

        def moc_key(node):
            ref = fabric.note_ref(node.path)
            if order == "path":
                return ("", ref)
            return (notes_obj._moc_label(node, reader_full).casefold(), ref)

        admitted_mocs = sorted(
            ((node, cid, moc_key(node), cat) for node, cid, cat in admitted_notes if vn.is_curator(node.path)),
            key=lambda entry: entry[2],
        )
        outs_of = ins_of = None
        if index.complete:
            outs_of, ins_of = notes_obj.reader_links(index, notes_obj._admitted(index, scope, reader_full, f, found))
        admitted_set = set(admitted_meta)
        all_clusters, guards, moc_members = [], {}, {}
        for node, cid, _k, cat in admitted_mocs:
            cluster_id = notes_obj.moc_cluster_id(cid, node.path)
            if cluster_id in guards:
                continue
            extra_pid = notes_obj._project(node.project) if node.project is not None else None
            contrib = (cid, cat == fabric.PRIVATE_CATEGORY, bool(node.path in cb_moc_paths and vn.is_moc(node.path)), extra_pid)
            guards[cluster_id] = ((contrib,), vn.is_hub(node.path))
            members = [node.path]
            if outs_of is not None:
                members.extend(q for q in outs_of(node.path) if q in admitted_set)
            moc_members[cluster_id] = members
            all_clusters.append({
                "clusterId": cluster_id, "kind": "moc", "label": notes_obj._moc_label(node, reader_full),
                "category": cat, "compartment": cid, "noteCount": len(members),
                "documentCount": sum(1 for p in members if vn.is_document_node(p, admitted_meta[p][2])),
                "mocCount": sum(1 for p in members if vn.is_curator(p)),
            })
        truncated_clusters = len(all_clusters) > vn.MAX_CLUSTERS
        clusters = all_clusters[:vn.MAX_CLUSTERS]
        page, lookahead = [], False
        for node, cid, k, _cat in admitted_mocs:
            if after is not None and k <= after:
                continue
            if len(page) == vn.PAGE:
                lookahead = True
                break
            page.append((node.path, cid, k))
    budget = vn._Budget(time.monotonic() + notes_obj.deadline_seconds)
    confirmed = notes_obj._confirm_page(page, scope, f, budget)
    out, partial, stale_clusters = [], False, set()
    for (path, cid, _k), got in zip(page, confirmed):
        if got is None:
            partial = True
            stale_clusters.add(notes_obj.moc_cluster_id(cid, path))
            continue
        out.append({**notes_obj.node_out(path, got, reader_full), "snippet": notes_obj.snippet_out(path, got, reader_full)})
    if stale_clusters:
        clusters = [c for c in clusters if c["clusterId"] not in stale_clusters]
    res = {
        "protocol_version": 2, "status": "list", "clusters": clusters, "truncatedClusters": truncated_clusters,
        "notes": out, "truncated": lookahead, "retrieval": budget.retrieval(partial),
    }
    if index.complete:
        kept_ids = {c["clusterId"] for c in clusters}
        note_to_cids = {}
        for cluster_id in kept_ids:
            for p in moc_members.get(cluster_id, ()):
                note_to_cids.setdefault(p, []).append(cluster_id)
        orphan_count, cluster_edges = notes_obj._cluster_galaxy(
            index, scope, reader_full, f, found, admitted_notes, clusters, note_to_cids,
            links=(outs_of, ins_of), has_custom_ic=True,
        )
        res["orphanCount"] = orphan_count
        res["clusterEdges"] = cluster_edges
    if lookahead:
        res["after"] = json.dumps(list(page[-1][2]), ensure_ascii=True, separators=(",", ":"))
    return res, [x["ref"] for x in out]


class RbPgPerfTests(unittest.TestCase):
    def setUp(self):
        _s0b = _s0b_mock.patch.object(_s0b_native, "wire_catalog", lambda _source, _ids: {}); _s0b.start(); self.addCleanup(_s0b.stop)  # S0b: this fake checkout serves no compartment catalog read
        self.key = Ed25519PrivateKey.generate()
        self.samples = ChannelSamples(DEP, CHAIN, lambda: None)
        self.guardian = Guardian(None, {"k": self.key.public_key()}, "iss", "aud", "secret", channel_sink=self.samples)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    @staticmethod
    @contextlib.contextmanager
    def _checkout():
        yield object()

    def _token(self):
        now = int(time.time())
        return jwt.encode(
            {"iss": "iss", "aud": "aud", "sub": "alice", "jti": "j1", "act": "relayhall-core", "grp": [], "iat": now, "nbf": now - 10, "exp": now + 60},
            self.key,
            algorithm="EdDSA",
            headers={"kid": "k", "typ": "rh-knowledge-assertion+jwt"},
        )

    def _build_small_source(self, **source_kwargs):
        nodes = [
            {
                "path": f"knowledge/shared/note-{i:02d}.md",
                "title": f"Burst Note {i:02d}",
                "type": "note",
                "relayhall_project": None,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": [],
                "wikilinks_truncated": False,
            }
            for i in range(30)
        ]
        idx = vn.VaultIndex({"nodes": nodes, "edges": [{"raw": "x"}]}, time.time())
        drv = _StubDriver(idx, full=True)
        src = pg_native.Source(
            self.guardian, Deployment(DEP, "iss", "aud"), CHAIN, self._checkout, self.tmp.name,
            [drv], ["relaybrain:note", "kf:shared", "kf:public", "kf:project", "kf:source", "kf:private", "kf:group"],
            rel.ClockBounds(0, 0, 0, 1000, 500_000_000), lambda: True,
            notes_driver=drv, **source_kwargs,
        )
        self.addCleanup(src.dispatch.close)
        return src

    def test_native_source_16_way_notes_list_burst_all_200(self):
        src = self._build_small_source()
        app = pg_native.application(src)
        barrier = threading.Barrier(16, timeout=5.0)
        scope_val = PrefilterScope(DEP, "alice", (COMP_SHARED, COMP_PUBLIC, COMP_PROJ, COMP_SRC), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

        def sync_prefilter(_owner):
            barrier.wait()
            return scope_val

        def fake_finalize(c, dep, chain, attempt, prepared, **kw):
            receipt = rel.Receipt(dep.id, chain, COMP_SHARED, 1, "a" * 64, attempt.request_hash, prepared.fingerprint(), enc.sha(prepared.body), len(prepared.body))
            return rel.Envelope._committed(prepared.body, receipt, ("tokens",), attempt.assertion_hash)

        def fake_confirmation(_owner, _result):
            m = time.monotonic_ns()
            w = time.time_ns()
            return rel.Confirmation(m, m, w, w + 10_000_000_000, ("tokens",))

        raw = json.dumps({
            "protocol_version": 2,
            "assertion": self._token(),
            "filter": {"version": 2, "kinds": ["docs"]},
            "order": "title",
        }).encode()
        asgi_scope = {
            "type": "http", "method": "POST", "path": "/knowledge/notes/list", "raw_path": b"/knowledge/notes/list",
            "query_string": b"", "headers": [(b"authorization", b"Bearer secret")],
            "http_version": "1.1", "server": ("test", 80), "client": ("test", 1), "scheme": "http",
        }

        async def run_burst():
            async def one():
                msgs = []
                async def receive():
                    return {"type": "http.request", "body": raw, "more_body": False}
                async def send(m):
                    msgs.append(m)
                await app(asgi_scope, receive, send)
                return msgs

            return await asyncio.gather(*(one() for _ in range(16)))

        with patch.object(src, "prefilter", side_effect=sync_prefilter), \
             patch.object(fa, "finalize", side_effect=fake_finalize), \
             patch.object(src, "confirmation", side_effect=fake_confirmation):
            responses = asyncio.run(run_burst())

        statuses = [msgs[0]["status"] for msgs in responses]
        self.assertEqual(statuses, [200] * 16)
        for msgs in responses:
            payload = json.loads(msgs[1]["body"])
            self.assertEqual(payload["status"], "list")
            self.assertEqual(len(payload["notes"]), 24)

    def test_native_source_max_concurrency_validation_and_saturation_sheds_503(self):
        for bad in (0, -1, 129, True, "24"):
            with self.assertRaises(ValueError):
                self._build_small_source(max_concurrency=bad)

        src = self._build_small_source(max_concurrency=2)
        app = pg_native.application(src)
        entered = threading.Event()
        entered_count = 0
        lock = threading.Lock()
        release = threading.Event()
        scope_val = PrefilterScope(DEP, "alice", (COMP_SHARED,), 1, 1, 1, 1, datetime.now(timezone.utc), "read")

        def blocking_prefilter(_owner):
            nonlocal entered_count
            with lock:
                entered_count += 1
                if entered_count == 2:
                    entered.set()
            release.wait(timeout=5.0)
            return scope_val

        def fake_finalize(c, dep, chain, attempt, prepared, **kw):
            receipt = rel.Receipt(dep.id, chain, COMP_SHARED, 1, "a" * 64, attempt.request_hash, prepared.fingerprint(), enc.sha(prepared.body), len(prepared.body))
            return rel.Envelope._committed(prepared.body, receipt, ("tokens",), attempt.assertion_hash)

        def fake_confirmation(_owner, _result):
            m = time.monotonic_ns()
            w = time.time_ns()
            return rel.Confirmation(m, m, w, w + 10_000_000_000, ("tokens",))

        raw = json.dumps({
            "protocol_version": 2,
            "assertion": self._token(),
            "filter": {"version": 2, "kinds": ["docs"]},
        }).encode()
        asgi_scope = {
            "type": "http", "method": "POST", "path": "/knowledge/notes/list", "raw_path": b"/knowledge/notes/list",
            "query_string": b"", "headers": [(b"authorization", b"Bearer secret")],
            "http_version": "1.1", "server": ("test", 80), "client": ("test", 1), "scheme": "http",
        }

        async def run_saturation():
            async def one():
                msgs = []
                async def receive():
                    return {"type": "http.request", "body": raw, "more_body": False}
                async def send(m):
                    msgs.append(m)
                await app(asgi_scope, receive, send)
                return msgs

            t1 = asyncio.create_task(one())
            t2 = asyncio.create_task(one())
            for _ in range(200):
                if entered.is_set():
                    break
                await asyncio.sleep(0.005)
            self.assertTrue(entered.is_set())
            shed = await one()
            release.set()
            r1, r2 = await asyncio.gather(t1, t2)
            return r1, r2, shed

        with patch.object(src, "prefilter", side_effect=blocking_prefilter), \
             patch.object(fa, "finalize", side_effect=fake_finalize), \
             patch.object(src, "confirmation", side_effect=fake_confirmation):
            r1, r2, shed = asyncio.run(run_saturation())

        self.assertEqual(r1[0]["status"], 200)
        self.assertEqual(r2[0]["status"], 200)
        self.assertEqual(shed[0]["status"], 503)
        self.assertEqual(shed[1]["body"], b'{"error":"unavailable"}')

    def test_source_defaults_dispatcher_byte_read_gate_and_pools(self):
        src = self._build_small_source()
        for _ in range(24):
            self.assertTrue(src.capacity.acquire(False))
        self.assertFalse(src.capacity.acquire(False))
        for _ in range(24):
            src.capacity.release()

        self.assertEqual(src.dispatch.pool._max_workers, 8)
        for _ in range(32):
            self.assertTrue(src.dispatch.slots.acquire(False))
        self.assertFalse(src.dispatch.slots.acquire(False))
        for _ in range(32):
            src.dispatch.slots.release()

        self.assertEqual(src.byte_read_gate.per_account, 8)
        self.assertEqual(src.byte_read_gate.global_limit, 16)
        with contextlib.ExitStack() as st:
            for _ in range(8):
                st.enter_context(src.byte_read_gate.acquire("acct-1"))
            with self.assertRaises(pg_native.ByteReadGateExceeded):
                with src.byte_read_gate.acquire("acct-1"):
                    pass
            for _ in range(8):
                st.enter_context(src.byte_read_gate.acquire("acct-2"))
            with self.assertRaises(pg_native.ByteReadGateExceeded):
                with src.byte_read_gate.acquire("acct-3"):
                    pass

        class _FakePool:
            def __init__(self, conninfo, **kwargs):
                self.kwargs = kwargs
                self.avail = [object() for _ in range(kwargs["max_size"])]
            def open(self, **kwargs): pass
            def getconn(self, **kwargs): return self.avail.pop()
            def putconn(self, c): self.avail.append(c)
            def close(self): pass

        pools = Pools("fixture", "fixture", factory=_FakePool)
        self.assertEqual(pools.content.kwargs["min_size"], 8)
        self.assertEqual(pools.content.kwargs["max_size"], 8)
        self.assertGreaterEqual(pools.content.kwargs["max_waiting"], 32)
        self.assertEqual(pools.content.kwargs["timeout"], 5.0)
        pools.close()

    def test_vault_notes_11000_node_list_and_grouped_list_under_25ms_and_byte_identical(self):
        n_nodes = 11000
        raw_nodes = []
        for i in range(n_nodes):
            if i == 301:
                path = "knowledge/shared/moc-cb-00301.md"
            elif i == 302:
                path = "knowledge/shared/moc-p1.md"
            elif i == 303:
                path = "knowledge/shared/hub-p1.md"
            elif i % 100 == 0:
                path = f"knowledge/shared/hubs/hub-topic-{i:05d}.md"
            elif i % 10 == 0:
                path = f"knowledge/projects/p-{i:05d}.md"
            elif i % 15 == 0:
                path = f"knowledge/groups/{GRP_UUID}/g-{i:05d}.md"
            elif i % 20 == 0:
                path = f"knowledge/sources/documents/doc-{i:05d}--abcdef01.md"
            elif i % 25 == 0:
                path = f"knowledge/users/alice/priv-{i:05d}.md"
            else:
                path = f"knowledge/shared/area-{i % 20:02d}/note-{i:05d}.md"
            is_priv = (i % 25 == 0 and i not in (301, 302, 303) and i % 100 != 0 and i % 10 != 0 and i % 15 != 0 and i % 20 != 0)
            links = [f"note-{(i + 1) % n_nodes:05d}", f"note-{(i + 7) % n_nodes:05d}"] if (i % 5 != 0 or is_priv) else []
            raw_nodes.append({
                "path": path,
                "title": f"Synthetic Note {i:05d}",
                "type": "moc" if (i in (302, 303) or i % 3 == 0) else "note",
                "relayhall_project": PROJ_UUID if (i % 10 == 0 or i in (302, 303)) else None,
                "clawboard_project": PROJ_UUID if i == 301 else None,
                "tombstoned": False if i in (301, 302, 303) else (i % 97 == 0),
                "retracted": False if i in (301, 302, 303) else (i % 131 == 0),
                "aliases": [],
                "wikilinks": links,
                "wikilinks_truncated": False,
            })

        idx = vn.VaultIndex({"nodes": raw_nodes, "edges": [{"raw": "x"}]}, 1000.0)
        scope_full = _Scope([COMP_SHARED, COMP_PUBLIC, COMP_PROJ, COMP_SRC, COMP_P1, COMP_G1, COMP_PRIV], owned=[COMP_PRIV])
        scope_part = _Scope([COMP_SHARED, COMP_PUBLIC])
        scope_proj_only = _Scope([COMP_P1])
        flt = {"version": 2, "kinds": ["docs"]}

        for full_flag, sc in ((True, scope_full), (False, scope_part), (False, scope_proj_only)):
            drv = _StubDriver(idx, full=full_flag)
            for req in (
                {"protocol_version": 2, "order": "title"},
                {"protocol_version": 2, "order": "path"},
                {"protocol_version": 2, "order": "title", "note_type": "moc"},
                {"protocol_version": 2, "group": "category"},
                {"protocol_version": 2, "group": "compartment"},
                {"protocol_version": 2, "group": "moc", "order": "title"},
                {"protocol_version": 2, "group": "moc", "order": "path"},
            ):
                got, got_refs = drv.notes.list(req, sc, flt)
                exp, exp_refs = _reference_list_and_group(drv.notes, idx, sc, flt, full_flag, req)
                self.assertEqual(
                    json.dumps(got, sort_keys=True),
                    json.dumps(exp, sort_keys=True),
                    f"byte parity mismatch for full={full_flag} req={req}",
                )
                self.assertEqual(got_refs, exp_refs)
                if "after" in exp:
                    req2 = {**req, "after": exp["after"]}
                    got2, _ = drv.notes.list(req2, sc, flt)
                    exp2, _ = _reference_list_and_group(drv.notes, idx, sc, flt, full_flag, req2)
                    self.assertEqual(json.dumps(got2, sort_keys=True), json.dumps(exp2, sort_keys=True))

        # Latency gate: < 25 ms pure-Python time on 11,000-node index (cold and warm)
        drv = _StubDriver(idx, full=True)
        for label, req in (
            ("list(title)", {"protocol_version": 2, "order": "title"}),
            ("list(path)", {"protocol_version": 2, "order": "path"}),
            ("grouped(category)", {"protocol_version": 2, "group": "category"}),
            ("grouped(compartment)", {"protocol_version": 2, "group": "compartment"}),
            ("grouped(moc)", {"protocol_version": 2, "group": "moc"}),
        ):
            with idx._grouped_cache_lock:
                idx._grouped_cache.clear()
            t0 = time.perf_counter()
            drv.notes.list(req, scope_full, flt)
            cold_ms = (time.perf_counter() - t0) * 1000.0
            t1 = time.perf_counter()
            drv.notes.list(req, scope_full, flt)
            warm_ms = (time.perf_counter() - t1) * 1000.0
            self.assertLess(cold_ms, 25.0, f"{label} cold took {cold_ms:.2f} ms (>= 25 ms)")
            self.assertLess(warm_ms, 25.0, f"{label} warm took {warm_ms:.2f} ms (>= 25 ms)")

        # Verify stats_door._own_readable_vault_stats speed and correctness too
        t_st = time.perf_counter()
        ok, _ts, readable = stats_door._own_readable_vault_stats(drv, scope_full, flt)
        stats_ms = (time.perf_counter() - t_st) * 1000.0
        self.assertTrue(ok)
        self.assertGreater(readable["notes"], 9000)
        self.assertLess(stats_ms, 25.0, f"stats_door took {stats_ms:.2f} ms (>= 25 ms)")

    def test_vault_notes_shared_moc_and_hub_same_project_do_not_collide(self):
        raw_nodes = [
            {
                "path": "knowledge/shared/moc-p1.md",
                "title": "Shared Project MOC",
                "type": "moc",
                "relayhall_project": PROJ_UUID,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": [],
                "wikilinks_truncated": False,
            },
            {
                "path": "knowledge/shared/hub-p1.md",
                "title": "Shared Topic Hub",
                "type": "moc",
                "relayhall_project": PROJ_UUID,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": [],
                "wikilinks_truncated": False,
            },
        ]
        for order_nodes in (raw_nodes, list(reversed(raw_nodes))):
            idx = vn.VaultIndex({"nodes": order_nodes, "edges": [{"raw": "x"}]}, 1000.0)
            drv = _StubDriver(idx, full=False)
            flt = {"version": 2, "kinds": ["docs"]}
            sc_p1 = _Scope([COMP_P1])
            for req in (
                {"protocol_version": 2, "group": "compartment"},
                {"protocol_version": 2, "group": "category"},
                {"protocol_version": 2, "group": "moc", "order": "title"},
            ):
                res, _refs = drv.notes.list(req, sc_p1, flt)
                exp, _ = _reference_list_and_group(drv.notes, idx, sc_p1, flt, False, req)
                self.assertEqual(json.dumps(res, sort_keys=True), json.dumps(exp, sort_keys=True))
                self.assertEqual(len(res["clusters"]), 1)
                self.assertEqual(res["clusters"][0]["noteCount"], 1)
                self.assertEqual(res["clusters"][0]["mocCount"], 1)
                if req["group"] == "category":
                    self.assertIsNone(res["clusters"][0]["compartment"])
                    self.assertEqual(res["clusters"][0]["category"], "kf:shared")
                else:
                    self.assertEqual(res["clusters"][0]["compartment"], COMP_P1)
            ok, _ts, rdb = stats_door._own_readable_vault_stats(drv, sc_p1, flt)
            self.assertTrue(ok)
            self.assertEqual(rdb["notes"], 1)
            self.assertEqual(rdb["mocs"], 1)

            sc_both = _Scope([COMP_SHARED, COMP_P1])
            comp_res, _ = drv.notes.list({"protocol_version": 2, "group": "compartment"}, sc_both, flt)
            by_cid = {c["compartment"]: c for c in comp_res["clusters"]}
            self.assertEqual(set(by_cid), {COMP_P1, COMP_SHARED})
            self.assertEqual(by_cid[COMP_P1]["noteCount"], 1)
            self.assertEqual(by_cid[COMP_SHARED]["noteCount"], 1)

    def test_vault_notes_private_to_shared_unambiguous_link_clears_orphan_count(self):
        raw_nodes = [
            {
                "path": "knowledge/users/alice/priv-link.md",
                "title": "Alice Private Link",
                "type": "note",
                "relayhall_project": None,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": ["target-shared"],
                "wikilinks_truncated": False,
            },
            {
                "path": "knowledge/shared/target-shared.md",
                "title": "Target Shared",
                "type": "note",
                "relayhall_project": None,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": [],
                "wikilinks_truncated": False,
            },
        ]
        idx = vn.VaultIndex({"nodes": raw_nodes, "edges": [{"raw": "x"}]}, 1000.0)
        drv = _StubDriver(idx, full=True)
        flt = {"version": 2, "kinds": ["docs"]}
        owner_scope = _Scope([COMP_SHARED, COMP_PRIV], owned=[COMP_PRIV])
        outsider_scope = _Scope([COMP_SHARED])

        for group in ("compartment", "category", "moc"):
            res_owner, _ = drv.notes.list({"protocol_version": 2, "group": group}, owner_scope, flt)
            self.assertEqual(res_owner["orphanCount"], 0, group)
            res_out, _ = drv.notes.list({"protocol_version": 2, "group": group}, outsider_scope, flt)
            self.assertEqual(res_out["orphanCount"], 1, group)

        ok1, _, rdb_owner = stats_door._own_readable_vault_stats(drv, owner_scope, flt)
        ok2, _, rdb_out = stats_door._own_readable_vault_stats(drv, outsider_scope, flt)
        self.assertTrue(ok1 and ok2)
        self.assertEqual(rdb_owner["orphans"], 0)
        self.assertEqual(rdb_out["orphans"], 1)

    def test_vault_notes_grouped_cache_handles_set_owned_and_active_compartments_change(self):
        raw_nodes = [
            {
                "path": "knowledge/users/alice/priv-only.md",
                "title": "Alice Note",
                "type": "note",
                "relayhall_project": None,
                "clawboard_project": None,
                "tombstoned": False,
                "retracted": False,
                "aliases": [],
                "wikilinks": [],
                "wikilinks_truncated": False,
            },
        ]
        idx = vn.VaultIndex({"nodes": raw_nodes, "edges": [{"raw": "x"}]}, 1000.0)
        drv = _StubDriver(idx, full=True)
        flt = {"version": 2, "kinds": ["docs"]}

        class _SetOwnedScope(frozenset):
            def __new__(cls, items, owned_set):
                s = super().__new__(cls, items)
                s.owned = set(owned_set)
                return s

        sc = _SetOwnedScope([COMP_PRIV], {COMP_PRIV})
        label_state = {"label": "Alice One"}

        def dyn_active():
            return {COMP_PRIV: ("personal", label_state["label"])}

        with patch.object(drv, "active_compartments", side_effect=dyn_active):
            r1, _ = drv.notes.list({"protocol_version": 2, "group": "compartment"}, sc, flt)
            self.assertEqual(r1["clusters"][0]["label"], "Alice One")
            label_state["label"] = "Alice Renamed"
            r2, _ = drv.notes.list({"protocol_version": 2, "group": "compartment"}, sc, flt)
            self.assertEqual(r2["clusters"][0]["label"], "Alice Renamed")



    def test_pg_governor_authority_uses_filtered_single_row_sql_and_fast_tuple_extraction(self):
        from relaybrain.foundation.postgres.governor_authority import (
            NATIVE_ACTIVE_COMPARTMENTS_SQL,
            NATIVE_BY_STABLE_SQL,
            NATIVE_COMPARTMENT_SQL,
            PgGovernorAuthority,
        )

        executed = []

        class _Col:
            def __init__(self, name):
                self.name = name

        class _Cur:
            def __init__(self):
                self.description = ()
                self._rows = []

            def execute(self, sql, params=None):
                executed.append((sql, params))
                if sql == NATIVE_BY_STABLE_SQL:
                    self.description = [_Col("id"), _Col("kind"), _Col("stable_id"), _Col("label"), _Col("state")]
                    self._rows = [(COMP_P1, "project", PROJ_UUID, "Project One", "active")]
                elif sql == NATIVE_COMPARTMENT_SQL:
                    self.description = [_Col("id"), _Col("kind"), _Col("stable_id"), _Col("label"), _Col("state")]
                    self._rows = [(COMP_P1, "project", PROJ_UUID, "Project One", "active")]
                elif sql == NATIVE_ACTIVE_COMPARTMENTS_SQL:
                    self.description = [_Col("id"), _Col("kind"), _Col("stable_id"), _Col("label")]
                    self._rows = [
                        (COMP_SHARED, "base", "kf:shared", "Shared"),
                        (COMP_P1, "project", PROJ_UUID, "Project One"),
                    ]
                else:
                    raise AssertionError(f"unexpected full catalog scan SQL: {sql}")
                return self

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return list(self._rows)

        class _Conn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self):
                return _Cur()

            def rollback(self):
                pass

        auth = PgGovernorAuthority(DEP, "https://issuer", "aud", lambda: _Conn(), chain=CHAIN)
        self.assertEqual(auth.by_stable("project", PROJ_UUID), (COMP_P1, "project", PROJ_UUID, "Project One", "active"))
        self.assertEqual(auth.compartment(COMP_P1), (COMP_P1, "project", PROJ_UUID, "Project One", "active"))
        # Verify tuple extraction works for tuple cursors
        orig_exec = executed[:]
        active = auth.active_compartments()
        self.assertEqual(active[0], (COMP_SHARED, "base", "kf:shared", "Shared"))
        # Verify dict rows also work via _extract_rows
        from relaybrain.foundation.postgres.governor_authority import _extract_rows
        self.assertEqual(
            _extract_rows(None, [{"id": COMP_P1, "kind": "project", "stable_id": PROJ_UUID, "label": None}], ("id", "kind", "stable_id", "label")),
            [(COMP_P1, "project", PROJ_UUID, None)],
        )
        self.assertEqual(len(orig_exec), 2)

    def test_lookup_snapshot_reuses_active_compartments_and_confirm_pool_persists(self):
        with tempfile.NamedTemporaryFile() as cred:
            cred.write(b"tok")
            cred.flush()
            active_calls = [0]

            class _Control:
                is_pg_authority = True

                def active_compartments(self):
                    active_calls[0] += 1
                    return [
                        (COMP_SHARED, "base", "kf:shared", "Shared"),
                        (COMP_PUBLIC, "base", "kf:public", "Public"),
                        (COMP_PROJ, "base", "kf:projects", "Projects"),
                        (COMP_SRC, "base", "kf:sources", "Sources"),
                        (COMP_P1, "project", PROJ_UUID, "Project One"),
                    ]

                def by_stable(self, kind, sid):
                    if (kind, sid) == ("project", PROJ_UUID):
                        return (COMP_P1, "project", PROJ_UUID, "Project One", "active")
                    return None

            drv = fabric.KnowledgeFabricDriver(
                _Control(),
                DEP,
                "http://127.0.0.1:9",
                cred.name,
                fabric.IdentityMap([]),
                base_ids={"shared": COMP_SHARED, "public": COMP_PUBLIC, "projects": COMP_PROJ, "sources": COMP_SRC},
                notes=True,
                index_refresh_seconds=9999.0,
            )
            try:
                with drv.lookup_snapshot():
                    self.assertTrue(drv.full_reader(frozenset([COMP_SHARED, COMP_PUBLIC, COMP_PROJ, COMP_SRC, COMP_P1])))
                    ac = drv.active_compartments()
                    self.assertIn(COMP_P1, ac)
                    self.assertEqual(active_calls[0], 1, "active_compartments inside lookup_snapshot must reuse snapshot")
                self.assertIsNone(getattr(drv._local, "lookup_active", None))
                drv.active_compartments()
                self.assertEqual(active_calls[0], 2)

                # Confirm pool is persistent across _confirm_page calls
                pool_a = drv.notes._get_confirm_pool()
                pool_b = drv.notes._get_confirm_pool()
                self.assertIs(pool_a, pool_b)
                self.assertEqual(pool_a._max_workers, 8)
            finally:
                drv.close()
                self.assertIsNone(drv.notes._confirm_pool)

if __name__ == "__main__":
    unittest.main()

