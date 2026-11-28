"""PostgreSQL authority & KF proposal state adapters (Wave A2: PG-cutover parity).

Replaces SQLite `Control` authority reads and `_SqliteState` proposal/JTI/ledger tables
when running on the PG cutover deployment without local SQLite control databases.
Never reads or stores secrets in logs or exceptions; fails closed on primary/snapshot denial.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
import json
import threading
import uuid

from ...control import AuditUnavailable, Control, Scope, SharedWriterList, StoreUnavailable
from ...security import Denied

WRITE_EVENT_SCHEMA = 2

WRITE_SCOPE_SQL = (
    "SELECT w.*, rb_governor.store_compartment(%s, 'personal', w.principal_id) AS owned_cid"
    " FROM rb_governor.write_scope(%s, %s, %s, %s, %s) AS w"
)
COMPARTMENT_META_SQL = (
    "SELECT id::text AS id, kind, stable_id, label, state, read_subjects"
    " FROM rb_governor.compartment_meta(%s, %s)"
)
ACTIVE_COMPARTMENTS_SQL = (
    "SELECT id::text AS id, kind, stable_id, label"
    " FROM rb_governor.active_compartments(%s)"
)
LEDGER_STATE_SQL = (
    "SELECT acl_epoch, authority_generation FROM rb_governor.ledger_state(%s)"
)
STORE_COMPARTMENT_SQL = "SELECT rb_governor.store_compartment(%s, %s, %s) AS cid"
GOVERNOR_ENSURE_KF_BASES_SQL = (
    "SELECT stable_id, compartment_id::text FROM rb_governor.ensure_kf_bases(%s)"
)
NATIVE_ENSURE_KF_BASES_SQL = (
    "SELECT stable_id, compartment_id::text FROM rb_access.native_ensure_kf_bases(%s, %s)"
)
NATIVE_CATALOG_SQL = (
    "SELECT id::text AS id, kind, stable_id, label, state"
    " FROM rb_access.native_compartment_catalog(%s, %s)"
)
NATIVE_ACTIVE_COMPARTMENTS_SQL = (
    "SELECT id::text AS id, kind, stable_id, label"
    " FROM rb_access.native_compartment_catalog(%s, %s)"
    " WHERE state = 'active'"
)
NATIVE_COMPARTMENT_SQL = (
    "SELECT id::text AS id, kind, stable_id, label, state"
    " FROM rb_access.native_compartment_catalog(%s, %s)"
    " WHERE id = %s::uuid LIMIT 1"
)
NATIVE_BY_STABLE_SQL = (
    "SELECT id::text AS id, kind, stable_id, label, state"
    " FROM rb_access.native_compartment_catalog(%s, %s)"
    " WHERE kind = %s AND stable_id = %s AND state = 'active' LIMIT 1"
)

KF_PROPOSAL_INSERT_SQL = (
    "INSERT INTO rb_governor.kf_proposals("
    "deployment_id, id, sub, account, op, kf_preview_id, kf_path, kf_path_sha256,"
    " content_sha256, byte_length, target_cid, target_kind, actor, project, task,"
    " expected_revision, revision_of_ref, basis_json, basis_kind, digest, generation,"
    " status, expires, created"
    ") VALUES ("
    "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', %s, %s"
    ")"
)


def _as_dict(cursor, row):
    if row is None or isinstance(row, dict):
        return row
    cols = [c.name for c in cursor.description]
    return dict(zip(cols, row))


def _extract_rows(cursor, rows, names):
    """Extract fixed column tuples from either dict rows or tuple rows without per-row dict allocation."""
    if not rows:
        return []
    first = rows[0]
    if isinstance(first, dict):
        return [tuple(r[n] for n in names) for r in rows]
    cols = [c.name for c in cursor.description]
    pos = tuple(cols.index(n) for n in names)
    if pos == tuple(range(len(names))) and all(isinstance(r, tuple) for r in rows):
        return rows
    return [tuple(r[i] for i in pos) for r in rows]


class PgGovernorAuthority:
    is_pg_authority = True
    """PostgreSQL authority read/check adapter matching SQLite `Control` authority semantics."""

    def __init__(
        self,
        deployment: str,
        issuer: str,
        audience: str,
        connect: Callable,
        *,
        chain: str | None = None,
    ):
        self.deployment = str(uuid.UUID(str(deployment)))
        self.issuer = issuer
        self.audience = audience
        self.connect = connect
        self.chain = str(uuid.UUID(str(chain))) if chain is not None else None
        self._gen_lock = threading.Lock()
        self._last_generation: int | None = None
        self._last_acl_epoch: int | None = None

    @contextmanager
    def _connection(self):
        ctx = self.connect()
        if hasattr(ctx, "__enter__"):
            with ctx as conn:
                yield conn
        else:
            try:
                yield ctx
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

    def write_scope(self, claims):
        """Atomic write/read scope + generation-bound shared_writers snapshot."""
        if hasattr(claims, "subject") and hasattr(claims, "groups"):
            sub, grp = claims.subject, list(claims.groups)
        else:
            sub = claims.get("sub") if hasattr(claims, "get") else None
            grp = claims.get("grp") if hasattr(claims, "get") else None
        if not isinstance(sub, str) or not 1 <= len(sub) <= 256 or not isinstance(grp, list) or len(grp) > 256:
            raise Denied(audited=False)
        if any(not isinstance(g, str) or len(g) > 256 for g in grp):
            raise Denied(audited=False)
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                raw = cur.execute(
                    WRITE_SCOPE_SQL,
                    (self.deployment, self.deployment, sub, list(grp), self.issuer, self.audience),
                ).fetchone()
                row = _as_dict(cur, raw)
                try:
                    conn.rollback()
                except Exception:
                    pass
        except Denied:
            raise
        except Exception:
            raise StoreUnavailable("authority store unavailable") from None
        if row is None or row.get("ready") is not True:
            raise StoreUnavailable("primary authority unavailable")
        principal_id = row.get("principal_id")
        if principal_id is None:
            raise Denied("authority")
        gen = int(row["authority_generation"])
        acl_epoch = int(row["acl_epoch"])
        with self._gen_lock:
            self._last_generation = gen
            self._last_acl_epoch = acl_epoch
        read_ids = tuple(str(x) for x in (row.get("read_compartments") or ()))
        write_ids = frozenset(str(x) for x in (row.get("write_compartments") or ()))
        owned_cid = row.get("owned_cid")
        owned = frozenset((str(owned_cid),)) if owned_cid is not None and str(owned_cid) in read_ids else frozenset()
        scope = Scope(read_ids, owned=owned)
        groups = frozenset(str(g) for g in (row.get("group_ids") or ()))
        if row.get("shared_writers_present"):
            writers = SharedWriterList(gen, frozenset(str(a) for a in (row.get("shared_writers") or ())))
        else:
            writers = SharedWriterList(gen, None)
        basis = {
            "generation": gen,
            "acl_version": acl_epoch,
            "checked_at": row.get("checked_at"),
        }
        return write_ids, scope, basis, principal_id, groups, writers

    def authority(self, claims, with_context: bool = False):
        """Control.authority parity adapter for Guardian.scope() and stats_door."""
        _w, scope, basis, _account, _groups, _writers = self.write_scope(claims)
        return (scope, basis) if with_context else scope

    def ledger_context(self) -> dict:
        """Return {'acl_version': int, 'generation': int|None} matching Control.ledger_context."""
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                row = _as_dict(cur, cur.execute(LEDGER_STATE_SQL, (self.deployment,)).fetchone())
                try:
                    conn.rollback()
                except Exception:
                    pass
        except Exception:
            raise AuditUnavailable("write ledger context unavailable") from None
        if row is None:
            raise AuditUnavailable("write ledger context unavailable")
        gen = row.get("authority_generation")
        return {
            "acl_version": int(row["acl_epoch"]),
            "generation": int(gen) if gen is not None and int(gen) > 0 else None,
        }

    def compartment_meta(self, cid: str):
        """Return raw meta dict for compartment `cid` or None."""
        try:
            norm = str(uuid.UUID(str(cid)))
        except (ValueError, TypeError):
            return None
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                row = _as_dict(cur, cur.execute(COMPARTMENT_META_SQL, (self.deployment, norm)).fetchone())
                try:
                    conn.rollback()
                except Exception:
                    pass
        except Exception:
            raise StoreUnavailable("authority compartment lookup unavailable") from None
        return row

    def compartment(self, cid: str):
        """Return (id, kind, stable_id, label, state) tuple matching SQLite Control."""
        if self.chain is not None:
            try:
                want = str(uuid.UUID(str(cid)))
            except ValueError:
                return None
            try:
                with self._connection() as conn:
                    cur = conn.cursor()
                    row = _as_dict(cur, cur.execute(NATIVE_COMPARTMENT_SQL, (self.deployment, self.chain, want)).fetchone())
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            except Exception:
                raise StoreUnavailable("native compartment lookup unavailable") from None
            if row is None:
                return None
            return (str(row["id"]), row["kind"], row["stable_id"], row["label"], row["state"])
        row = self.compartment_meta(cid)
        if row is None:
            return None
        return (str(row["id"]), row["kind"], row["stable_id"], row["label"], row["state"])

    def by_stable(self, kind: str, stable_id: str):
        """Return active (id, kind, stable_id, label, state) by (kind, stable_id) or None."""
        if not isinstance(kind, str) or not isinstance(stable_id, str):
            return None
        if self.chain is not None:
            try:
                with self._connection() as conn:
                    cur = conn.cursor()
                    row = _as_dict(
                        cur,
                        cur.execute(NATIVE_BY_STABLE_SQL, (self.deployment, self.chain, kind, stable_id)).fetchone(),
                    )
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            except Exception:
                raise StoreUnavailable("authority stable compartment lookup unavailable") from None
            if row is None or row["state"] != "active":
                return None
            return (str(row["id"]), row["kind"], row["stable_id"], row["label"], row["state"])
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                cid_row = _as_dict(cur, cur.execute(STORE_COMPARTMENT_SQL, (self.deployment, kind, stable_id)).fetchone())
                cid = cid_row["cid"] if cid_row else None
                row = _as_dict(cur, cur.execute(COMPARTMENT_META_SQL, (self.deployment, cid)).fetchone()) if cid else None
                try:
                    conn.rollback()
                except Exception:
                    pass
        except Exception:
            raise StoreUnavailable("authority stable compartment lookup unavailable") from None
        if row is None or row["state"] != "active":
            return None
        return (str(row["id"]), row["kind"], row["stable_id"], row["label"], row["state"])

    def readers(self, cid: str):
        """Return (set_of_subjects_or_None, 'private'|'base') matching Governor._readers."""
        row = self.compartment_meta(cid)
        if row is None or row["state"] != "active":
            return frozenset(), "private"
        kind = row["kind"]
        if kind == "personal":
            return frozenset({("user", row["stable_id"])}), "private"
        if kind in ("project", "group"):
            raw_subjects = row.get("read_subjects") or []
            if isinstance(raw_subjects, str):
                raw_subjects = json.loads(raw_subjects)
            return frozenset((str(pair[0]), str(pair[1])) for pair in raw_subjects), "base"
        return None, "base"

    def active_compartments(self) -> list[tuple[str, str, str, str]]:
        """Return [(id, kind, stable_id, label)] for all active compartments in this deployment."""
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                if self.chain is not None:
                    rows = cur.execute(NATIVE_ACTIVE_COMPARTMENTS_SQL, (self.deployment, self.chain)).fetchall()
                else:
                    rows = cur.execute(ACTIVE_COMPARTMENTS_SQL, (self.deployment,)).fetchall()
                extracted = _extract_rows(cur, rows, ("id", "kind", "stable_id", "label"))
                out = [(str(cid), kind, sid, lbl or "") for cid, kind, sid, lbl in extracted]
                try:
                    conn.rollback()
                except Exception:
                    pass
                return out
        except Exception:
            raise StoreUnavailable("active compartment catalog unavailable") from None

    def personal_labels(self, users=None) -> list[str]:
        """Return sorted truncated personal labels matching Governor._audience reader labels."""
        active = self.active_compartments()
        if users is None:
            return sorted((lbl or "")[:128] for _cid, kind, _sid, lbl in active if kind == "personal")
        want = set(users)
        return sorted((lbl or "")[:128] for _cid, kind, sid, lbl in active if kind == "personal" and sid in want)

    def ensure_kf_bases(self) -> dict[str, str]:
        """Ensure all four base compartments exist and return {short_name: uuid}."""
        try:
            with self._connection() as conn:
                with conn.transaction():
                    cur = conn.cursor()
                    if self.chain is not None:
                        rows = cur.execute(NATIVE_ENSURE_KF_BASES_SQL, (self.deployment, self.chain)).fetchall()
                    else:
                        rows = cur.execute(GOVERNOR_ENSURE_KF_BASES_SQL, (self.deployment,)).fetchall()
                    mapped = {}
                    for r in rows:
                        d = _as_dict(cur, r)
                        sid = str(d["stable_id"])
                        short = sid.split(":", 1)[1] if ":" in sid else sid
                        mapped[short] = str(d["compartment_id"])
                    return mapped
        except Exception:
            raise StoreUnavailable("kf base compartment initialization failed") from None

    def ensure_base(self, deployment: str, stable_id: str, label: str = "", provenance: str = "") -> str:
        """Drop-in Control.ensure_base adapter for KnowledgeFabricDriver / NativeStore."""
        if str(uuid.UUID(str(deployment))) != self.deployment:
            raise ValueError("deployment mismatch")
        if not isinstance(stable_id, str) or ":" not in stable_id:
            raise ValueError("unexpected base compartment: " + repr(stable_id))
        prefix, short = stable_id.split(":", 1)
        if prefix not in ("kf", "rb") or short not in ("shared", "public", "projects", "sources"):
            raise ValueError("unexpected base compartment: " + repr(stable_id))
        bases = self.ensure_kf_bases()
        if short not in bases:
            raise StoreUnavailable("missing base compartment: " + stable_id)
        return bases[short]

    def resolve_store_cid(self, store_compartment_id: str) -> str | None:
        """Validate active compartment id from native store."""
        row = self.compartment(store_compartment_id)
        if row is None or row[4] != "active":
            return None
        return row[0]

    def generation(self) -> int | None:
        try:
            return self.ledger_context()["generation"]
        except AuditUnavailable:
            with self._gen_lock:
                return self._last_generation

    def catalog(self) -> dict[str, tuple[str, str, str, str]]:
        """Enumerate all deployment compartments."""
        if self.chain is None:
            return {cid: (kind, sid, lbl, "active") for cid, kind, sid, lbl in self.active_compartments()}
        try:
            with self._connection() as conn:
                cur = conn.cursor()
                rows = cur.execute(NATIVE_CATALOG_SQL, (self.deployment, self.chain)).fetchall()
                out = {
                    str(cid): (kind, sid, lbl, state)
                    for cid, kind, sid, lbl, state in _extract_rows(cur, rows, ("id", "kind", "stable_id", "label", "state"))
                }
                try:
                    conn.rollback()
                except Exception:
                    pass
                return out
        except Exception:
            raise StoreUnavailable("native compartment catalog unavailable") from None


class PgKfState:
    """PostgreSQL state & hash-chained ledger adapter for Governor KF write targets."""

    def __init__(self, control: PgGovernorAuthority, connect: Callable | None = None):
        self.control = control
        self.deployment = control.deployment
        self.connect = connect or control.connect

    @contextmanager
    def _conn(self):
        ctx = self.connect()
        if hasattr(ctx, "__enter__"):
            with ctx as conn:
                yield conn
        else:
            try:
                yield ctx
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

    def _append_event(self, cur, event: dict):
        Control.check_write_event(event)
        body = {
            "kind": "write",
            "schema_version": WRITE_EVENT_SCHEMA,
            **{k: event.get(k) for k in Control.WRITE_EVENT_FIELDS},
            **self.control.ledger_context(),
        }
        payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
        cur.execute("SELECT rb_governor.append_event(%s, %s::jsonb)", (self.deployment, payload)).fetchone()

    def write_event(self, event: dict, c=None):
        try:
            if c is not None:
                self._append_event(c.cursor() if hasattr(c, "cursor") else c, event)
                return
            with self._conn() as conn:
                with conn.transaction():
                    self._append_event(conn.cursor(), event)
        except AuditUnavailable:
            raise
        except Exception as error:
            raise AuditUnavailable("pg governor write ledger unavailable") from error

    def claim_jti(self, jti: str, exp: int, now: int) -> bool:
        try:
            with self._conn() as conn:
                with conn.transaction():
                    cur = conn.cursor()
                    cur.execute("DELETE FROM rb_governor.jti WHERE deployment_id=%s AND exp+10<%s", (self.deployment, int(now)))
                    row = cur.execute(
                        "INSERT INTO rb_governor.jti(deployment_id, jti, exp) VALUES(%s, %s, %s)"
                        " ON CONFLICT(deployment_id, jti) DO NOTHING RETURNING jti",
                        (self.deployment, jti, int(exp)),
                    ).fetchone()
                    return row is not None
        except Exception:
            raise AuditUnavailable("pg governor jti replay table unavailable") from None

    def open_counts(self, account: str, now: int) -> tuple[int, int]:
        try:
            with self._conn() as conn:
                cur = conn.cursor()
                row = _as_dict(
                    cur,
                    cur.execute(
                        "SELECT count(*) FILTER (WHERE account=%s)::bigint AS mine, count(*)::bigint AS total"
                        " FROM rb_governor.kf_proposals"
                        " WHERE deployment_id=%s AND status='open' AND expires>%s",
                        (account, self.deployment, int(now)),
                    ).fetchone(),
                )
                try:
                    conn.rollback()
                except Exception:
                    pass
                return int(row["mine"]), int(row["total"])
        except Exception:
            raise StoreUnavailable("pg governor open counts unavailable") from None

    def insert_proposal(self, v: dict, event: dict):
        try:
            with self._conn() as conn:
                with conn.transaction():
                    cur = conn.cursor()
                    cur.execute(
                        KF_PROPOSAL_INSERT_SQL,
                        (
                            self.deployment,
                            v["id"],
                            v["sub"],
                            v["account"],
                            v["op"],
                            v["kf_preview_id"],
                            v["kf_path"],
                            v["kf_path_sha256"],
                            v["content_sha256"],
                            int(v["byte_length"]),
                            v["target_cid"],
                            v["target_kind"],
                            v.get("actor"),
                            v.get("project"),
                            v.get("task"),
                            v["expected_revision"],
                            v.get("revision_of_ref"),
                            v.get("basis_json", "[]"),
                            v.get("basis_kind"),
                            v["digest"],
                            v.get("generation"),
                            int(v["expires"]),
                            int(v["created"]),
                        ),
                    )
                    self._append_event(cur, event)
        except AuditUnavailable:
            raise
        except Exception:
            raise AuditUnavailable("pg governor proposal insert failed") from None

    def load(self, pid: str):
        try:
            with self._conn() as conn:
                cur = conn.cursor()
                row = _as_dict(
                    cur,
                    cur.execute(
                        "SELECT * FROM rb_governor.kf_proposals WHERE deployment_id=%s AND id=%s",
                        (self.deployment, pid),
                    ).fetchone(),
                )
                try:
                    conn.rollback()
                except Exception:
                    pass
                if row is None:
                    return None
                row["target_cid"] = str(row["target_cid"])
                return row
        except Exception:
            raise StoreUnavailable("pg governor proposal load failed") from None

    def set_digest(self, pid: str, digest: str, event: dict):
        try:
            with self._conn() as conn:
                with conn.transaction():
                    cur = conn.cursor()
                    cur.execute(
                        "UPDATE rb_governor.kf_proposals SET digest=%s WHERE deployment_id=%s AND id=%s",
                        (digest, self.deployment, pid),
                    )
                    self._append_event(cur, event)
        except AuditUnavailable:
            raise
        except Exception:
            raise AuditUnavailable("pg governor proposal update failed") from None

    def daily_commits(self, account: str, day: int) -> int:
        try:
            with self._conn() as conn:
                cur = conn.cursor()
                r1 = _as_dict(
                    cur,
                    cur.execute(
                        "SELECT count(*)::bigint AS n FROM rb_governor.kf_proposals"
                        " WHERE deployment_id=%s AND account=%s AND status='committed' AND committed>=%s",
                        (self.deployment, account, int(day)),
                    ).fetchone(),
                )
                r2 = _as_dict(
                    cur,
                    cur.execute(
                        "SELECT count(*)::bigint AS n FROM rb_governor.proposals"
                        " WHERE deployment_id=%s AND account=%s AND status='committed' AND committed>=%s",
                        (self.deployment, account, int(day)),
                    ).fetchone(),
                )
                try:
                    conn.rollback()
                except Exception:
                    pass
                return int(r1["n"]) + int(r2["n"])
        except Exception:
            raise StoreUnavailable("pg governor daily cap query failed") from None

    def close(self, pid: str, status: str):
        try:
            with self._conn() as conn:
                with conn.transaction():
                    conn.cursor().execute(
                        "UPDATE rb_governor.kf_proposals SET status=%s WHERE deployment_id=%s AND id=%s AND status='open'",
                        (status, self.deployment, pid),
                    )
        except Exception:
            pass

    def commit_proposal(self, pid: str, committed: int, result: dict, event: dict):
        result_json = json.dumps(result, separators=(",", ":"))
        try:
            with self._conn() as conn:
                with conn.transaction():
                    cur = conn.cursor()
                    cur.execute(
                        "UPDATE rb_governor.kf_proposals SET status='committed', committed=%s, result_json=%s"
                        " WHERE deployment_id=%s AND id=%s",
                        (int(committed), result_json, self.deployment, pid),
                    )
                    self._append_event(cur, event)
        except AuditUnavailable:
            raise
        except Exception:
            raise AuditUnavailable("pg governor commit proposal failed") from None
