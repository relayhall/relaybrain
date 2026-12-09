"""Default store N4: the Governor's native target (default store design section 8.1 [C6]; build row N4).

Governor v0 (governor.py) writes Knowledge Fabric notes through the broker. With `governor.target = "native"` it writes
the same notes into RelayBrain's own PostgreSQL store instead, through the store's one note door (0017_notes: only the
login relaybrain_governor writes a note head, revision or note row). What does NOT change (section 8.1):
- the propose -> preview -> commit contract, its codes and its wire (RB-11 C.2, C.11);
- the INTERSECTION audience and the authority: who may write where is decided RELAY-SIDE, from the lifecycle snapshot
  this relay applied (control.write_scope), the snapshot's `shared_writers` element included (549cc51f). Owner ruling
  E438(4): the native write target ships only while the Governor reads shared_writers from its relay-side lifecycle
  store; the store's PostgreSQL lifecycle record keeps the 13 keys its contract knows, and nothing here reads writer
  rules from the store;
- the separate write credential: the write login (relaybrain_governor) is never the read login
  (relaybrain_governor_reader), each from its own file, checked by the session user at every connection;
- the ceilings: 20 open proposals per account, 40 open in total, 100 commits per account per UTC day, 32 KiB per
  proposal (E97).

What the broker enforced is re-implemented here, one parity row per broker-side code (PARITY): the private-marker egress
scan (at commit, as the broker scans at commit), the daily relay cap (per store deployment and UTC day), the
expected-revision compare-and-set (at propose and again inside the commit transaction), the own-note rule (the note
row's owner) and the frontmatter stamps (rendered here exactly as RB-11 C.10 lays them out). The note is written
through the store's S2 statements in ONE transaction: the CAS bytes and their commitment, the head (create-only, or a
compare-and-set on its version and hash), the revision, the note row, the outbox row 'notes/index' and the proposal's
status with its ledger event. `write_proposals`, `write_jti` and the write ledger live in PostgreSQL (schema
rb_governor, proposal 0019_governor); the rendered bytes of an open proposal stay in process memory only (RB-11 C.1).

The erasure guards are never bypassed: the Governor writes as relaybrain_governor and nothing else, so 0018's
erased_head_guard (23514) and 0017's door (55000, 55006) refuse any write to an erased or erasing reference; an update
is refused before that already, at propose, when an erasure request was ever opened for the reference.

Connection strings are read per connection from their files (mode 0600, deployment tree only), never logged, never
returned and never put into an exception.
"""
import datetime, hashlib, json, re, time, uuid
from pathlib import Path

from .control import AuditUnavailable, Control, StoreUnavailable, WRITE_EVENT_SCHEMA
from .foundation import blobstore
from .foundation.postgres import notes as note_store

WRITE_ROLE = "relaybrain_governor"
READ_ROLE = "relaybrain_governor_reader"
# One document-digest job per document: effect_kind "documents/digest/<deployment>/<ref>" (0022's outbox door admits
# "documents/..." from the governor; the ingest worker claims its own deployment's prefix and digests that ref only).
DOC_DIGEST_KIND_PREFIX = "documents/digest/"


def doc_digest_kind(deployment_id, ref):
    return "%s%s/%s" % (DOC_DIGEST_KIND_PREFIX, str(uuid.UUID(str(deployment_id))), ref)


CAP_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))"
SHARED_STABLE_ID = note_store.SHARED_STABLE_ID
PUBLIC_STABLE_ID = note_store.PUBLIC_STABLE_ID
NATIVE_SETTINGS = {"write_conninfo_file", "read_conninfo_file", "deployment_id", "cas_root", "private_markers",
                   "daily_commits_total", "connect_timeout_seconds"}
MAX_MARKERS = 256
OUTBOX_KIND = "notes/index"
CAP_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
# The SQLSTATEs the store's erasure guards raise: 0018 erased_head_guard 23514, 0017 never-written-again 55000, an
# erasure open for the reference 55006. A write that meets one is target_not_writable, never retried, never bypassed.
ERASURE_STATES = ("23514", "55000", "55006")

# One row per broker-side code (KF_KNOWN in governor.py): the C.11 code the native target answers and where it is
# enforced. "n/a" rows name a broker mechanism the native target does not have at all.
PARITY = {
    "cas_conflict": ("revision_conflict", "update: head version and sha256 at propose, and the compare-and-set in the commit transaction"),
    "not_found": ("revision_conflict", "update of a reference with no note head"),
    "project_unmapped": ("target_not_writable", "no active store compartment for the target (rb_governor.store_compartment)"),
    "scope_denied": ("target_not_writable", "the stored note's compartment is not the target's"),
    "not_own_note": ("not_own_note", "the note row's owner is not the account"),
    "preview_cap": ("unavailable", "the Governor's open_total ceiling (no broker preview cache)"),
    "writes_disabled": ("unavailable", "the store or a login unreachable or refused"),
    "reserved_name": ("reserved_name", "the Governor's title-stem check before any store call"),
    "preview_unknown": ("proposal_expired", "no proposal row, or no bytes cached in this process"),
    "preview_expired": ("proposal_expired", "the proposal TTL (540 s)"),
    "egress_blocked": ("egress_blocked", "the private-marker scan at commit (governor.native.private_markers; notes and split non-personal documents)"),
    "daily_cap": ("daily_cap", "the daily relay cap per store deployment and UTC day (governor.native.daily_commits_total)"),
    "content_invalid": ("content_invalid", "the Governor's request validation (unchanged)"),
    "content_has_frontmatter": ("content_invalid", "the Governor's frontmatter refusal (unchanged)"),
    "relay_headers_invalid": ("n/a", "no relay headers: the Governor calls the store directly"),
    "relay_read_refused": ("n/a", "no relay read: the read-back uses the read login"),
    "path_escape": ("n/a", "no vault paths: refs are note/<32 hex> chosen by the store"),
}

NATIVE_SENTENCE = {
    "private": "Only the owning account can read this note in RelayBrain's native store",
    "base": "Every reader this compartment admits can read this note in RelayBrain's native store",
}
NATIVE_WRITERS = "RelayBrain Governor (the native store's note door) on behalf of RelayHall accounts"


def _int_setting(settings, key, default, low, high):
    value = settings.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ValueError("invalid governor native setting " + key)
    return value


def check_settings(settings):
    """The governor.native block -> a dict of validated values; anything else refuses start-up."""
    if not isinstance(settings, dict) or set(settings) - NATIVE_SETTINGS:
        raise ValueError("invalid governor native settings")
    write, read = settings.get("write_conninfo_file"), settings.get("read_conninfo_file")
    for value in (write, read, settings.get("cas_root")):
        if not isinstance(value, str) or not value.startswith("/"):
            raise ValueError("invalid governor native path")
    if Path(write) == Path(read):
        raise ValueError("the governor write credential must not be the read credential")
    deployment = settings.get("deployment_id")
    if not isinstance(deployment, str) or not _UUID.fullmatch(deployment):
        raise ValueError("invalid governor native deployment_id")
    markers = settings.get("private_markers")
    if (not isinstance(markers, list) or len(markers) > MAX_MARKERS
            or not all(isinstance(m, str) and 3 <= len(m) <= 128 for m in markers)):
        raise ValueError("invalid governor native private_markers")
    return {"write_conninfo_file": write, "read_conninfo_file": read, "deployment_id": deployment,
            "cas_root": settings["cas_root"], "private_markers": tuple(m.casefold() for m in markers),
            "daily_commits_total": int(_int_setting(settings, "daily_commits_total", 400, 1, 10000)),
            "connect_timeout_seconds": int(_int_setting(settings, "connect_timeout_seconds", 3, 1, 30))}


def egress_hit(text, markers):
    """The private-marker scan: True when `text` carries any configured marker (case-insensitive). Never says which."""
    folded = text.casefold()
    return any(m in folded for m in markers)


def _iso(epoch):
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stored_date(raw):
    """The `date:` line of a stored note's frontmatter when it is a %FT%TZ UTC timestamp, else None (RB-11 C.10)."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---\n", 4)
    for line in text[4:end if end > 0 else 0].split("\n"):
        if line.startswith("date: ") and _UTC.fullmatch(line[6:].strip()):
            return line[6:].strip()
    return None


def render(*, title, note_type, tags, target, account, task, body, now, date=None, authority="agent-derived", retire=False):
    """The note bytes, laid out exactly as RB-11 C.10 (and Amendment A1's owner/group stamps) lay them out."""
    if target.kind == "base":
        visibility = "public" if target.stable_id == PUBLIC_STABLE_ID else "shared"
    else:
        visibility = {"personal": "private", "group": "group"}.get(target.kind, "project")
    lines = ["---", "title: " + json.dumps(title), "date: " + (date or _iso(now)), "updated: " + _iso(now),
             "type: " + note_type, "tags: " + json.dumps(tags), "visibility: " + visibility,
             "authority: " + authority, "confidence: stated", "captured-by: relaybrain/" + account, "owner: " + account]
    if target.kind == "project":
        lines += ["relayhall_project: " + target.stable_id, "group: " + target.stable_id]
    elif target.kind == "group":
        lines += ["group: " + target.stable_id]
    if task:
        lines.append("relayhall-task-id: " + json.dumps(task))
    lines.append("ai-first: true")
    if retire:
        lines.append("tombstoned: true")
    lines += ["---", ""]
    return "\n".join(lines) + "\n" + body.rstrip() + "\n"


def _psycopg_connect(conninfo, timeout):
    import psycopg  # noqa: PLC0415 - the native target only
    from psycopg.rows import dict_row  # noqa: PLC0415
    return psycopg.connect(conninfo, connect_timeout=timeout, row_factory=dict_row)


def sqlstate(error):
    return getattr(error, "sqlstate", None)


# PostgreSQL undefined_table: the one storage failure PgState.daily_commits reads as "no documents yet".
UNDEFINED_TABLE = "42P01"


class NativeStore:
    """The native store as the Governor sees it: two logins, the CAS root, the store deployment."""

    def __init__(self, control, deployment, settings, *, connect=None, cas_backend=None):
        cfg = check_settings(settings)
        self.control, self.deployment = control, deployment        # the relay-side (Control) deployment
        self.store_deployment = cfg["deployment_id"]
        self.write_file, self.credential_file = cfg["write_conninfo_file"], cfg["read_conninfo_file"]
        self.markers, self.daily_total = cfg["private_markers"], cfg["daily_commits_total"]
        self.timeout = cfg["connect_timeout_seconds"]
        self.cas = blobstore.CasWriter(cfg["cas_root"], cas_backend=cas_backend)
        self.cas_root = self.cas.root
        self.staging_dir = Path(settings.get("staging_dir") or (self.cas_root.parent / "staging"))
        self.documents_cfg = dict(settings.get("documents") or {})
        self._connect = connect or _psycopg_connect
        # The relay-side twins of the store's fixed shared and public areas: base compartments every admitted
        # principal reads (Control.authority); both join W only for the snapshot's shared_writers (Governor._authority).
        self.base_ids = {
            "shared": control.ensure_base(deployment, SHARED_STABLE_ID, "shared", "deployment-config"),
            "public": control.ensure_base(deployment, PUBLIC_STABLE_ID, "public", "deployment-config"),
        }

    # -- connections: one per call, the session user checked every time
    @staticmethod
    def _conninfo(path):
        try:
            with open(path, "rb") as handle:
                raw = handle.read(4097)
        except OSError:
            raise StoreUnavailable() from None
        value = raw.strip()
        if not value or len(raw) > 4096:
            raise StoreUnavailable()
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            raise StoreUnavailable() from None

    def _open(self, path, role):
        try:
            connection = self._connect(self._conninfo(path), self.timeout)
        except StoreUnavailable:
            raise
        except Exception:
            raise StoreUnavailable() from None
        try:
            user = connection.execute("SELECT session_user AS u").fetchone()["u"]
            connection.rollback()
        except Exception:
            connection.close()
            raise StoreUnavailable() from None
        if user != role:     # N6: the write login is never the read login, and neither is any other role
            connection.close()
            raise StoreUnavailable()
        return connection

    def writer(self):
        return self._open(self.write_file, WRITE_ROLE)

    def reader(self):
        return self._open(self.credential_file, READ_ROLE)

    # -- reads
    def store_compartment(self, kind, stable_id):
        """The active store compartment for a relay-side target, or None (parity: project_unmapped)."""
        with self.writer() as c:
            row = c.execute("SELECT rb_governor.store_compartment(%s,%s,%s) AS id",
                            (self.store_deployment, kind, stable_id)).fetchone()
            c.rollback()
        return str(row["id"]) if row and row["id"] is not None else None

    def note_head(self, ref):
        """The head of one note reference through the read login (rb_governor.note_head), or None."""
        with self.reader() as c:
            row = c.execute("SELECT * FROM rb_governor.note_head(%s,%s)", (self.store_deployment, ref)).fetchone()
            c.rollback()
        return dict(row) if row else None

    def blob(self, digest):
        """The CAS bytes of `digest`, verified, or None."""
        if self.cas.cas_backend is not None:
            try:
                data = self.cas.cas_backend.get(digest)
            except Exception:
                return None
            return data if isinstance(data, bytes) and len(data) <= blobstore.MAX_OBJECT_BYTES and hashlib.sha256(data).hexdigest() == digest else None
        try:
            with blobstore.open_cas_file(self.cas.root, digest) as handle:    # sharded, then a legacy flat file
                data = handle.read(blobstore.MAX_OBJECT_BYTES + 1)
        except (OSError, ValueError):
            return None
        return data if hashlib.sha256(data).hexdigest() == digest else None

    # -- the commit transaction
    def write_note(self, p, raw, committed, result, deadline, project_id, target_key, account_limit, *,
                   authority="agent-derived", retire=False, links=()):
        """ONE transaction as relaybrain_governor: the proposal row locked; the day's cap lock, then both daily caps
        counted; the store compartment re-checked; then the CAS bytes, head, revision, note row, outbox row and the
        proposal's status. -> ("written", version) or ("committed", stored result) for a proposal another commit
        already wrote (it waited on the row lock). A refusal is a governor.Refusal and the transaction wrote nothing.
        `project_id` is the re-resolved target's project (None for a personal or shared note); `target_key` its store
        (kind, stable id); `account_limit` the per-account daily commit cap. The write-commit ledger event is the
        caller's, after the read-back (the kf target's order)."""
        from .governor import Refusal  # noqa: PLC0415 - circular at import time
        from .foundation.postgres import publication, revisions  # noqa: PLC0415 - the native target only
        dep, ref = self.store_deployment, p["ref"]
        digest = hashlib.sha256(raw).hexdigest()
        if digest != p["content_sha256"]:
            raise Refusal("internal_error")
        try:
            connection = self.writer()
        except StoreUnavailable:
            raise Refusal("unavailable", reason="store_unavailable") from None
        try:
            with connection.transaction():
                left = max(1, int((deadline - time.monotonic()) * 1000))
                connection.execute("SELECT set_config('statement_timeout', %s, true)", (str(left),))
                row = connection.execute("SELECT status, result_json FROM rb_governor.proposals WHERE deployment_id=%s"
                                         " AND id=%s FOR UPDATE", (dep, p["id"])).fetchone()
                if row is None:
                    raise Refusal("proposal_expired")
                if row["status"] == "committed":
                    return "committed", row["result_json"]
                if row["status"] != "open":
                    raise Refusal("proposal_expired")
                day = int(time.time()) // 86400 * 86400
                # Both daily caps are counted under ONE lock per store deployment and UTC day, held to the commit, so
                # concurrent commits are counted one after another (READ COMMITTED alone lets them all count the same).
                connection.execute(CAP_LOCK_SQL, ("rb_governor.daily/%s/%d" % (dep, day),))
                total = connection.execute("SELECT count(*) AS n FROM rb_governor.proposals WHERE deployment_id=%s"
                                           " AND committed>=%s", (dep, day)).fetchone()["n"]
                if total >= self.daily_total:          # parity: the broker's daily relay cap
                    raise Refusal("daily_cap")
                mine = connection.execute("SELECT count(*) AS n FROM rb_governor.proposals WHERE deployment_id=%s"
                                          " AND account=%s AND committed>=%s", (dep, p["account"], day)).fetchone()["n"]
                if mine >= account_limit:              # the per-account daily commit cap (E97), counted under the lock
                    raise Refusal("daily_cap")
                # The store compartment is still the one the proposal resolved (disabled or replaced since: refused).
                now_cid = connection.execute("SELECT rb_governor.store_compartment(%s,%s,%s) AS id",
                                             (dep, target_key[0], target_key[1])).fetchone()["id"]
                if now_cid is None or str(now_cid) != p["store_compartment"]:
                    raise Refusal("target_not_writable")
                self.cas.put(connection, raw, "text/markdown")
                category = note_store.note_category(p["note_type"])
                if p["op"] == "capture":
                    # Create-only: a head that already exists for the ref is a unique violation (23505 below:
                    # revision_conflict), and the transaction writes nothing.
                    version = connection.execute(
                        "INSERT INTO rb_publication.heads(deployment_id,ref,compartment_id,content_sha256,byte_length,title,"
                        "kind,category,publication_version,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,'docs',%s,1,false)"
                        " RETURNING publication_version",
                        (dep, ref, p["store_compartment"], digest, len(raw), p["title"], category)).fetchone()
                    connection.execute(
                        "INSERT INTO rb_notes.notes(deployment_id,ref,compartment_id,note_type,owner_account,captured_by,"
                        "authority,project_id,task_id,tombstoned) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,false)",
                        (dep, ref, p["store_compartment"], p["note_type"], p["account"], "relaybrain/" + p["account"],
                         authority, project_id, p["task"]))
                else:
                    version = connection.execute(
                        "UPDATE rb_publication.heads SET content_sha256=%s,byte_length=%s,title=%s,kind='docs',category=%s,"
                        "publication_version=publication_version+1,tombstoned=%s WHERE deployment_id=%s AND ref=%s"
                        " AND publication_version=%s AND content_sha256=%s RETURNING publication_version",
                        (digest, len(raw), p["title"], category, bool(retire), dep, ref, p["expected_version"],
                         p["expected_revision"])).fetchone()
                    if version is None:                # parity cas_conflict: the head moved since the proposal
                        raise Refusal("revision_conflict")
                    connection.execute(
                        "UPDATE rb_notes.notes SET note_type=%s,captured_by=%s,authority=%s,task_id=%s,updated_at=clock_timestamp(),"
                        "tombstoned=%s WHERE deployment_id=%s AND ref=%s",
                        (p["note_type"], "relaybrain/" + p["account"], authority, p["task"], bool(retire), dep, ref))
                version = int(version["publication_version"])
                revisions.record(connection, dep, ref, version, digest, publication.revision_id(dep, ref, version, digest))
                if not retire:
                    for link in links:
                        connection.execute(
                            "INSERT INTO rb_notes.links(deployment_id,from_ref,from_version,token,link_kind,target,"
                            "cited_revision,anchor_text) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                            (dep, ref, version, link["token"], link["kind"], link["target"], link["cited_revision"],
                             link["anchor_text"]))
                connection.execute("INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)", (str(uuid.uuid4()), OUTBOX_KIND))
                connection.execute("UPDATE rb_governor.proposals SET status='committed',committed=%s,result_json=%s"
                                   " WHERE deployment_id=%s AND id=%s", (committed, json.dumps(result), dep, p["id"]))
            return "written", version
        except Refusal:
            raise
        except AuditUnavailable:
            raise Refusal("unavailable") from None
        except Exception as error:
            code = sqlstate(error)
            if code in ERASURE_STATES:
                raise Refusal("target_not_writable") from None
            if code == "23505":
                raise Refusal("revision_conflict") from None
            raise Refusal("unavailable", reason="store_unavailable") from None
        finally:
            connection.close()


    # -- document proposals, janitor, startup rule & commits (DD-2 §§4, 5, 6.1, 7.5, 9.3, 10)
    def startup_expire_documents(self, staging_dir=None):
        """Restart rule (§4, N12): on Governor startup, mark every open document proposal expired (clearing sample
        and original_filename) and unlink its staging file."""
        st_dir = Path(staging_dir) if staging_dir is not None else self.staging_dir
        dep = self.store_deployment
        names = []
        with self.writer() as c:
            with c.transaction():
                rows = c.execute(
                    "UPDATE rb_governor.document_proposals SET state='expired', sample=NULL, original_filename=NULL"
                    " WHERE deployment_id=%s AND state='open' RETURNING staging_name",
                    (dep,),
                ).fetchall()
                for r in rows:
                    if r.get("staging_name"):
                        names.append(r["staging_name"])
        for name in names:
            try:
                (st_dir / name).unlink(missing_ok=True)
            except OSError:
                pass
        if st_dir.is_dir():
            for child in st_dir.glob("rb-tmp-*"):
                try:
                    child.unlink(missing_ok=True)
                except OSError:
                    pass

    def run_document_janitor(self, staging_dir=None, *, orphan_age_seconds: float = 600.0):
        """Janitor (§4, N12): under FOR UPDATE row lock, transition open proposals past expires_at -> expired
        (clearing sample and original_filename) and only then unlink the staging file; also unlink orphan staging
        files older than TTL + 60s (600s)."""
        st_dir = Path(staging_dir) if staging_dir is not None else self.staging_dir
        dep = self.store_deployment
        unlinked = []
        active_names = set()
        with self.writer() as c:
            with c.transaction():
                rows = c.execute(
                    "SELECT proposal_id, staging_name FROM rb_governor.document_proposals"
                    " WHERE deployment_id=%s AND state='open' AND expires_at <= clock_timestamp() FOR UPDATE",
                    (dep,),
                ).fetchall()
                for r in rows:
                    c.execute(
                        "UPDATE rb_governor.document_proposals SET state='expired', sample=NULL, original_filename=NULL"
                        " WHERE deployment_id=%s AND proposal_id=%s",
                        (dep, r["proposal_id"]),
                    )
                    if r.get("staging_name"):
                        unlinked.append(r["staging_name"])
                live_rows = c.execute(
                    "SELECT staging_name FROM rb_governor.document_proposals"
                    " WHERE deployment_id=%s AND state IN ('open','committing') AND staging_name IS NOT NULL",
                    (dep,),
                ).fetchall()
                for lr in live_rows:
                    active_names.add(lr["staging_name"])
        for name in unlinked:
            try:
                (st_dir / name).unlink(missing_ok=True)
            except OSError:
                pass
        now = time.time()
        if st_dir.is_dir():
            for child in st_dir.glob("rb-tmp-*"):
                if child.name in active_names:
                    continue
                try:
                    st = child.stat()
                    if now - st.st_mtime >= orphan_age_seconds:
                        child.unlink(missing_ok=True)
                except OSError:
                    pass

    def open_document_counts(self, account):
        dep = self.store_deployment
        with self.writer() as c:
            row = c.execute(
                "SELECT count(*) FILTER (WHERE account=%s) AS mine_count,"
                " coalesce(sum(byte_length) FILTER (WHERE account=%s), 0) AS mine_bytes,"
                " coalesce(sum(byte_length), 0) AS total_bytes"
                " FROM rb_governor.document_proposals"
                " WHERE deployment_id=%s AND upload_class='document'"
                " AND state IN ('open','committing') AND staging_name IS NOT NULL"
                " AND expires_at > clock_timestamp()",
                (account, account, dep),
            ).fetchone()
            c.rollback()
        return int(row["mine_count"]), int(row["mine_bytes"]), int(row["total_bytes"])

    def open_large_media_counts(self, account):
        dep = self.store_deployment
        with self.writer() as c:
            row = c.execute(
                "SELECT count(*) FILTER (WHERE account=%s) AS mine_count,"
                " count(*) AS total_count"
                " FROM rb_governor.document_proposals"
                " WHERE deployment_id=%s AND upload_class='large_media'"
                " AND state IN ('open','committing') AND staging_name IS NOT NULL"
                " AND expires_at > clock_timestamp()",
                (account, dep),
            ).fetchone()
            c.rollback()
        return int(row["mine_count"]), int(row["total_count"])

    def daily_document_bytes(self, account, day):
        dep = self.store_deployment
        with self.writer() as c:
            row = c.execute(
                "SELECT coalesce(sum(byte_length), 0) AS b FROM rb_documents.documents"
                " WHERE deployment_id=%s AND owner_account=%s AND created_at >= to_timestamp(%s)",
                (dep, account, day),
            ).fetchone()
            c.rollback()
        return int(row["b"])

    def check_document_quotas(
        self,
        account,
        project_id,
        add_bytes,
        *,
        lifetime_bytes_default=10 * 1024 * 1024 * 1024,
        project_quotas_fallback=None,
    ):
        from .foundation.postgres import quotas  # noqa: PLC0415

        dep = self.store_deployment
        fb = dict(project_quotas_fallback or {})
        try:
            with self.writer() as c:
                policy = quotas.get_policy(c, dep)
                row_exists = c.execute(
                    "SELECT 1 FROM rb_documents.quota_policies WHERE deployment_id=%s", (dep,)
                ).fetchone() is not None
                eff_lifetime = policy["accountLifetimeBytes"] if row_exists else int(lifetime_bytes_default)
                proj_limit = quotas.effective_project_quota(c, dep, project_id) if project_id is not None else None
                if proj_limit is None and project_id is not None:
                    proj_limit = fb.get(project_id)
                refusal = quotas.check_storage_quotas(
                    c,
                    dep,
                    account,
                    project_id,
                    int(add_bytes),
                    account_lifetime_limit=eff_lifetime,
                    project_limit=proj_limit,
                )
                c.rollback()
                return refusal
        except Exception as error:
            if sqlstate(error) in (UNDEFINED_TABLE, "42883"):
                return None
            raise

    def insert_document_proposal(
        self,
        v,
        event,
        state_ledger,
        *,
        max_open_proposals_per_account: int = 8,
        max_staged_bytes_per_account: int = 128 * 1024 * 1024,
        max_staged_bytes_global: int = 512 * 1024 * 1024,
        max_open_large_media_per_account: int = 1,
        max_open_large_media_global: int = 2,
    ):
        from .governor import Refusal  # noqa: PLC0415

        dep = self.store_deployment
        account = v["account"]
        byte_len = int(v["byte_length"])
        upload_class = v.get("upload_class") or "document"
        with self.writer() as c:
            with c.transaction():
                c.execute(CAP_LOCK_SQL, ("rb_governor.staging_global/%s" % (dep,),))
                if v.get("staging_name") is not None:
                    if upload_class == "large_media":
                        lm_row = c.execute(
                            "SELECT count(*) FILTER (WHERE account=%s) AS mine_count, count(*) AS total_count"
                            " FROM rb_governor.document_proposals"
                            " WHERE deployment_id=%s AND upload_class='large_media'"
                            " AND state IN ('open','committing') AND staging_name IS NOT NULL"
                            " AND expires_at > clock_timestamp()",
                            (account, dep),
                        ).fetchone()
                        if (
                            int(lm_row["mine_count"]) >= max_open_large_media_per_account
                            or int(lm_row["total_count"]) >= max_open_large_media_global
                        ):
                            raise Refusal("staging_full")
                    else:
                        row = c.execute(
                            "SELECT count(*) FILTER (WHERE account=%s) AS mine_count,"
                            " coalesce(sum(byte_length) FILTER (WHERE account=%s), 0) AS mine_bytes,"
                            " coalesce(sum(byte_length), 0) AS total_bytes"
                            " FROM rb_governor.document_proposals"
                            " WHERE deployment_id=%s AND upload_class='document'"
                            " AND state IN ('open','committing') AND staging_name IS NOT NULL"
                            " AND expires_at > clock_timestamp()",
                            (account, account, dep),
                        ).fetchone()
                        if (
                            int(row["mine_count"]) >= max_open_proposals_per_account
                            or int(row["mine_bytes"]) + byte_len > max_staged_bytes_per_account
                            or int(row["total_bytes"]) + byte_len > max_staged_bytes_global
                        ):
                            raise Refusal("staging_full")
                manifest_chunks_json = (
                    json.dumps(v["manifest_chunks"], separators=(",", ":"), sort_keys=True)
                    if v.get("manifest_chunks") is not None else None
                )
                c.execute(
                    "INSERT INTO rb_governor.document_proposals("
                    "deployment_id,proposal_id,sub,account,acting_principal,target_compartment,sha256,byte_length,"
                    "media_type,staging_name,original_filename,probe_verdicts,sample,preview_digest,state,expires_at,"
                    "upload_class,manifest_sha256,manifest_chunks"
                    ") VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,'open',to_timestamp(%s),%s,%s,%s::jsonb)",
                    (
                        dep,
                        v["proposal_id"],
                        v["sub"],
                        v["account"],
                        v["acting_principal"],
                        v["target_compartment"],
                        v["sha256"],
                        int(v["byte_length"]),
                        v["media_type"],
                        v.get("staging_name"),
                        v.get("original_filename"),
                        json.dumps(v["probe_verdicts"]) if v.get("probe_verdicts") is not None else None,
                        v.get("sample"),
                        v["preview_digest"],
                        int(v["expires"]),
                        upload_class,
                        v.get("manifest_sha256"),
                        manifest_chunks_json,
                    ),
                )
                state_ledger.write_event(event, c)

    def load_document_proposal(self, pid):
        dep = self.store_deployment
        with self.writer() as c:
            row = c.execute(
                "SELECT *, extract(epoch FROM expires_at)::bigint AS expires_epoch,"
                " expires_at <= clock_timestamp() AS is_expired"
                " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s",
                (dep, pid),
            ).fetchone()
            c.rollback()
        return dict(row) if row else None

    def set_document_digest(self, pid, digest, event, state_ledger):
        dep = self.store_deployment
        with self.writer() as c:
            with c.transaction():
                c.execute(
                    "UPDATE rb_governor.document_proposals SET preview_digest=%s"
                    " WHERE deployment_id=%s AND proposal_id=%s AND state='open'",
                    (digest, dep, pid),
                )
                state_ledger.write_event(event, c)

    def expire_document_proposal(self, pid, staging_dir=None):
        dep = self.store_deployment
        st_dir = Path(staging_dir) if staging_dir is not None else self.staging_dir
        name = None
        try:
            with self.writer() as c:
                with c.transaction():
                    row = c.execute(
                        "UPDATE rb_governor.document_proposals SET state='expired', sample=NULL, original_filename=NULL"
                        " WHERE deployment_id=%s AND proposal_id=%s AND state='open' RETURNING staging_name",
                        (dep, pid),
                    ).fetchone()
                    if row:
                        name = row.get("staging_name")
        except Exception:
            pass
        if name:
            try:
                (st_dir / name).unlink(missing_ok=True)
            except OSError:
                pass

    def document_row(self, ref):
        dep = self.store_deployment
        with self.writer() as c:
            row = c.execute(
                "SELECT d.*, h.publication_version, h.content_sha256,"
                " rb_documents.erasure_open(d.deployment_id, d.ref) AS erasure_open"
                " FROM rb_documents.documents d"
                " JOIN rb_publication.heads h ON h.deployment_id=d.deployment_id AND h.ref=d.ref"
                " WHERE d.deployment_id=%s AND d.ref=%s",
                (dep, ref),
            ).fetchone()
            c.rollback()
        return dict(row) if row else None

    def documents_by_sha256(self, content_sha256: str) -> list[dict]:
        dep = self.store_deployment
        with self.writer() as c:
            rows = c.execute(
                "SELECT d.*, h.publication_version, h.content_sha256,"
                " rb_documents.erasure_open(d.deployment_id, d.ref) AS erasure_open"
                " FROM rb_documents.documents d"
                " JOIN rb_publication.heads h ON h.deployment_id=d.deployment_id AND h.ref=d.ref"
                " WHERE d.deployment_id=%s AND h.content_sha256=%s"
                " AND NOT d.tombstoned AND NOT d.erased"
                " AND NOT rb_documents.erasure_open(d.deployment_id, d.ref)"
                " ORDER BY d.created_at DESC, d.ref ASC",
                (dep, content_sha256),
            ).fetchall()
            c.rollback()
        return [dict(r) for r in rows]

    def document_digestion_counts(self, *, admitted_targets=None, owner_account=None, include_paused_others=True):
        """Count live native document digestion states across the deployment (or caller-admitted compartments)."""
        dep = self.store_deployment
        select_cols = (
            "SELECT"
            " count(*) FILTER (WHERE review_paused"
            " OR (digestion_state='quarantined' AND released_sha256 IS NULL)) AS review_paused,"
            " count(*) FILTER (WHERE NOT review_paused"
            " AND (digestion_state='queued' OR (digestion_state='quarantined' AND released_sha256 IS NOT NULL))) AS working,"
            " count(*) FILTER (WHERE NOT review_paused AND digestion_state='done') AS digested,"
            " count(*) FILTER (WHERE NOT review_paused AND left(digestion_state, 7)='absent:') AS failed"
            " FROM rb_documents.documents"
        )
        try:
            with self.writer() as c:
                if admitted_targets is None:
                    row = c.execute(
                        select_cols
                        + " WHERE deployment_id=%s AND NOT tombstoned AND NOT erased"
                        " AND NOT rb_documents.erasure_open(deployment_id, ref)",
                        (dep,),
                    ).fetchone()
                    c.rollback()
                else:
                    store_cids = []
                    for kind, stable_id in admitted_targets:
                        if kind not in ("personal", "project", "group", "base", "public"):
                            continue
                        if kind == "base" and stable_id not in (SHARED_STABLE_ID, PUBLIC_STABLE_ID):
                            continue
                        comp_row = c.execute(
                            "SELECT rb_governor.store_compartment(%s,%s,%s) AS id",
                            (dep, kind, stable_id),
                        ).fetchone()
                        if comp_row and comp_row["id"] is not None:
                            store_cids.append(str(comp_row["id"]))
                    if not store_cids:
                        c.rollback()
                        return {"working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
                    where = (
                        " WHERE deployment_id=%s AND NOT tombstoned AND NOT erased"
                        " AND NOT rb_documents.erasure_open(deployment_id, ref)"
                        " AND compartment_id = ANY(%s::uuid[])"
                    )
                    params = [dep, store_cids]
                    if not include_paused_others:
                        if owner_account:
                            where += " AND (owner_account=%s OR (NOT review_paused AND digestion_state <> 'quarantined'))"
                            params.append(owner_account)
                        else:
                            where += " AND NOT review_paused AND digestion_state <> 'quarantined'"
                    row = c.execute(select_cols + where, params).fetchone()
                    c.rollback()
        except Exception as error:
            if sqlstate(error) == UNDEFINED_TABLE:
                return None
            raise
        return {
            "working": int(row["working"]),
            "digested": int(row["digested"]),
            "reviewPaused": int(row["review_paused"]),
            "failed": int(row["failed"]),
        }

    def commit_document_create(
        self,
        p,
        staging_path,
        ref,
        target_key,
        store_cid,
        title,
        authority,
        project_id,
        task_id,
        probe_verdicts,
        page_count,
        digestion_state,
        account_limit,
        daily_bytes_limit,
        event,
        state_ledger,
        deadline,
        *,
        max_bytes: int = blobstore.MAX_OBJECT_BYTES,
        lifetime_bytes_limit: int = 10 * 1024 * 1024 * 1024,
        project_quotas_fallback: dict | None = None,
    ):
        from .governor import Refusal  # noqa: PLC0415
        from .foundation.postgres import publication, quotas, revisions  # noqa: PLC0415

        dep = self.store_deployment
        is_large_media = (p.get("upload_class") == "large_media")
        manifest_bytes = None
        manifest_chunks = None
        head_digest = p["sha256"]
        head_category = "relaybrain:large-media" if is_large_media else "relaybrain:document"
        if is_large_media:
            manifest_chunks = list(p.get("manifest_chunks") or [])
            manifest_bytes, computed_manifest_sha = blobstore.canonical_large_media_manifest(
                whole_sha256=p["sha256"],
                total_bytes=int(p["byte_length"]),
                media_type=p["media_type"],
                chunks=manifest_chunks,
            )
            if computed_manifest_sha != p.get("manifest_sha256"):
                raise Refusal("internal_error")
            head_digest = computed_manifest_sha
        day = int(time.time()) // 86400 * 86400
        try:
            connection = self.writer()
        except StoreUnavailable:
            raise Refusal("unavailable", reason="store_unavailable") from None
        marked_committing = False
        try:
            # 1. Under FOR UPDATE row lock (§4, N12), verify state='open' and mark 'committing' so the 60s janitor
            #    cannot unlink staging_path while CasWriter.commit_staged hashes and links it on the idle connection.
            with connection.transaction():
                left = max(1, int((deadline - time.monotonic()) * 1000))
                connection.execute("SELECT set_config('statement_timeout', %s, true)", (str(left),))
                row = connection.execute(
                    "SELECT state, expires_at <= clock_timestamp() AS is_expired"
                    " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s FOR UPDATE",
                    (dep, p["proposal_id"]),
                ).fetchone()
                if row is None or row["state"] != "open" or row["is_expired"]:
                    raise Refusal("proposal_expired")
                connection.execute(
                    "UPDATE rb_governor.document_proposals SET state='committing'"
                    " WHERE deployment_id=%s AND proposal_id=%s",
                    (dep, p["proposal_id"]),
                )
            marked_committing = True

            def db_work(conn, _obj_ref):
                left_inner = max(1, int((deadline - time.monotonic()) * 1000))
                conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(left_inner),))
                prow = conn.execute(
                    "SELECT state, expires_at <= clock_timestamp() AS is_expired"
                    " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s FOR UPDATE",
                    (dep, p["proposal_id"]),
                ).fetchone()
                if prow is None or prow["state"] != "committing" or prow["is_expired"]:
                    raise Refusal("proposal_expired")

                conn.execute(CAP_LOCK_SQL, ("rb_governor.daily/%s/%d" % (dep, day),))
                note_total = conn.execute(
                    "SELECT count(*) AS n FROM rb_governor.proposals WHERE deployment_id=%s AND committed>=%s",
                    (dep, day),
                ).fetchone()["n"]
                doc_total = conn.execute(
                    "SELECT count(*) AS n FROM rb_documents.documents"
                    " WHERE deployment_id=%s AND created_at >= to_timestamp(%s)",
                    (dep, day),
                ).fetchone()["n"]
                if note_total + doc_total >= self.daily_total:
                    raise Refusal("daily_cap")
                note_mine = conn.execute(
                    "SELECT count(*) AS n FROM rb_governor.proposals"
                    " WHERE deployment_id=%s AND account=%s AND committed>=%s",
                    (dep, p["account"], day),
                ).fetchone()["n"]
                doc_mine = conn.execute(
                    "SELECT count(*) AS n FROM rb_documents.documents"
                    " WHERE deployment_id=%s AND owner_account=%s AND created_at >= to_timestamp(%s)",
                    (dep, p["account"], day),
                ).fetchone()["n"]
                if note_mine + doc_mine >= account_limit:
                    raise Refusal("daily_cap")
                bytes_today = conn.execute(
                    "SELECT coalesce(sum(byte_length), 0) AS b FROM rb_documents.documents"
                    " WHERE deployment_id=%s AND owner_account=%s AND created_at >= to_timestamp(%s)",
                    (dep, p["account"], day),
                ).fetchone()["b"]
                if int(bytes_today) + int(p["byte_length"]) > daily_bytes_limit:
                    raise Refusal("daily_bytes")
                try:
                    row_exists = conn.execute(
                        "SELECT 1 FROM rb_documents.quota_policies WHERE deployment_id=%s", (dep,)
                    ).fetchone() is not None
                except Exception as err:
                    if sqlstate(err) in (UNDEFINED_TABLE, "42883"):
                        row_exists = None
                    else:
                        raise
                if row_exists is not None:
                    policy = quotas.get_policy(conn, dep)
                    eff_lifetime = policy["accountLifetimeBytes"] if row_exists else int(lifetime_bytes_limit)
                    eff_daily = min(int(daily_bytes_limit), int(policy["accountDailyBytes"])) if row_exists else int(daily_bytes_limit)
                    proj_limit = quotas.effective_project_quota(conn, dep, project_id) if project_id is not None else None
                    if proj_limit is None and project_id is not None and project_quotas_fallback:
                        proj_limit = project_quotas_fallback.get(project_id)
                    q_refusal = quotas.check_storage_quotas(
                        conn,
                        dep,
                        p["account"],
                        project_id,
                        int(p["byte_length"]),
                        account_daily_used_bytes=int(bytes_today),
                        account_daily_limit=eff_daily,
                        account_lifetime_limit=eff_lifetime,
                        project_limit=proj_limit,
                    )
                    if q_refusal is not None:
                        raise Refusal("daily_bytes", reason=q_refusal)
                now_cid = conn.execute(
                    "SELECT rb_governor.store_compartment(%s,%s,%s) AS id",
                    (dep, target_key[0], target_key[1]),
                ).fetchone()["id"]
                if now_cid is None or str(now_cid) != str(store_cid):
                    raise Refusal("target_not_writable")

                conn.execute(
                    "INSERT INTO rb_publication.heads("
                    "deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned"
                    ") VALUES (%s,%s,%s,%s,%s,%s,'docs',%s,1,false)",
                    (dep, ref, store_cid, head_digest, int(p["byte_length"]), title, head_category),
                )
                revisions.record(
                    conn, dep, ref, 1, head_digest, publication.revision_id(dep, ref, 1, head_digest)
                )
                conn.execute(
                    "INSERT INTO rb_documents.documents("
                    "deployment_id,ref,compartment_id,owner_account,captured_by,authority,project_id,task_id,"
                    "media_type,byte_length,page_count,original_filename,probe_verdicts,digestion_state,tombstoned,erased,"
                    "is_large_media,manifest_sha256,whole_sha256"
                    ") VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,false,false,%s,%s,%s)",
                    (
                        dep,
                        ref,
                        store_cid,
                        p["account"],
                        "relaybrain/" + p["account"],
                        authority,
                        project_id,
                        task_id,
                        p["media_type"],
                        int(p["byte_length"]),
                        page_count,
                        p.get("original_filename"),
                        json.dumps(probe_verdicts) if probe_verdicts is not None else None,
                        digestion_state,
                        is_large_media,
                        head_digest if is_large_media else None,
                        p["sha256"] if is_large_media else None,
                    ),
                )
                if is_large_media:
                    for ch in manifest_chunks:
                        conn.execute(
                            "INSERT INTO rb_documents.large_media_chunks("
                            "deployment_id,manifest_ref,chunk_index,chunk_sha256,byte_length"
                            ") VALUES (%s,%s,%s,%s,%s)",
                            (dep, ref, int(ch["index"]), ch["sha256"], int(ch["length"])),
                        )
                conn.execute(
                    "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)",
                    (str(uuid.uuid4()), doc_digest_kind(dep, ref)),
                )
                conn.execute(
                    "UPDATE rb_governor.document_proposals SET state='committed', sample=NULL, original_filename=NULL"
                    " WHERE deployment_id=%s AND proposal_id=%s",
                    (dep, p["proposal_id"]),
                )
                state_ledger.write_event(event, conn)

            if is_large_media:
                self.cas.commit_staged_chunked(
                    connection,
                    staging_path,
                    whole_digest=p["sha256"],
                    whole_length=int(p["byte_length"]),
                    manifest_digest=head_digest,
                    manifest_bytes=manifest_bytes,
                    chunks=manifest_chunks,
                    media_type=p["media_type"],
                    db_work=db_work,
                )
            else:
                self.cas.commit_staged(
                    connection,
                    staging_path,
                    digest=p["sha256"],
                    byte_length=int(p["byte_length"]),
                    media_type=p["media_type"],
                    db_work=db_work,
                    max_bytes=max_bytes,
                )
            marked_committing = False
        except Refusal:
            raise
        except blobstore.CommitUnverified:
            marked_committing = False
            raise Refusal("commit_unverified", ref=ref) from None
        except blobstore.CasAnomaly:
            raise Refusal("internal_error") from None
        except AuditUnavailable:
            raise Refusal("unavailable") from None
        except Exception as error:
            code = sqlstate(error)
            if code in ERASURE_STATES:
                raise Refusal("target_not_writable") from None
            if code == "23505":
                raise Refusal("revision_conflict") from None
            raise Refusal("unavailable", reason="store_unavailable") from None
        finally:
            if marked_committing and not connection.closed and not getattr(connection, "broken", False):
                try:
                    with connection.transaction():
                        connection.execute(
                            "UPDATE rb_governor.document_proposals SET state='open'"
                            " WHERE deployment_id=%s AND proposal_id=%s AND state='committing'",
                            (dep, p["proposal_id"]),
                        )
                except Exception:
                    pass
            connection.close()

    def commit_document_retire(self, p, ref, event, state_ledger, deadline):
        from .governor import Refusal  # noqa: PLC0415

        dep = self.store_deployment
        try:
            connection = self.writer()
        except StoreUnavailable:
            raise Refusal("unavailable", reason="store_unavailable") from None
        try:
            with connection.transaction():
                left = max(1, int((deadline - time.monotonic()) * 1000))
                connection.execute("SELECT set_config('statement_timeout', %s, true)", (str(left),))
                prow = connection.execute(
                    "SELECT state, expires_at <= clock_timestamp() AS is_expired"
                    " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s FOR UPDATE",
                    (dep, p["proposal_id"]),
                ).fetchone()
                if prow is None or prow["state"] != "open" or prow["is_expired"]:
                    raise Refusal("proposal_expired")
                doc = connection.execute(
                    "SELECT owner_account, tombstoned, erased FROM rb_documents.documents"
                    " WHERE deployment_id=%s AND ref=%s FOR UPDATE",
                    (dep, ref),
                ).fetchone()
                if doc is None or doc["tombstoned"] or doc["erased"]:
                    raise Refusal("revision_conflict")
                if doc["owner_account"] != p["account"]:
                    raise Refusal("not_own_note")
                orig_upd = connection.execute(
                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                    " WHERE deployment_id=%s AND ref=%s RETURNING publication_version",
                    (dep, ref),
                ).fetchone()
                if orig_upd is None:
                    raise Refusal("revision_conflict")
                connection.execute(
                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                    " WHERE deployment_id=%s AND ref=%s RETURNING publication_version",
                    (dep, ref + ".text"),
                )
                connection.execute(
                    "UPDATE rb_publication.heads SET tombstoned=true, publication_version=publication_version+1"
                    " WHERE deployment_id=%s AND ref=%s RETURNING publication_version",
                    (dep, ref + ".transcript"),
                )
                connection.execute(
                    "UPDATE rb_documents.documents SET tombstoned=true WHERE deployment_id=%s AND ref=%s",
                    (dep, ref),
                )
                connection.execute(
                    "UPDATE rb_governor.document_proposals SET state='committed', sample=NULL, original_filename=NULL"
                    " WHERE deployment_id=%s AND proposal_id=%s",
                    (dep, p["proposal_id"]),
                )
                state_ledger.write_event(event, connection)
        except Refusal:
            raise
        except AuditUnavailable:
            raise Refusal("unavailable") from None
        except Exception as error:
            code = sqlstate(error)
            if code in ERASURE_STATES:
                raise Refusal("target_not_writable") from None
            raise Refusal("unavailable", reason="store_unavailable") from None
        finally:
            connection.close()

    def commit_document_review_release(self, p, ref, event, state_ledger, deadline):
        from .governor import Refusal  # noqa: PLC0415

        dep = self.store_deployment
        try:
            connection = self.writer()
        except StoreUnavailable:
            raise Refusal("unavailable", reason="store_unavailable") from None
        try:
            with connection.transaction():
                left = max(1, int((deadline - time.monotonic()) * 1000))
                connection.execute("SELECT set_config('statement_timeout', %s, true)", (str(left),))
                prow = connection.execute(
                    "SELECT state, expires_at <= clock_timestamp() AS is_expired"
                    " FROM rb_governor.document_proposals WHERE deployment_id=%s AND proposal_id=%s FOR UPDATE",
                    (dep, p["proposal_id"]),
                ).fetchone()
                if prow is None or prow["state"] != "open" or prow["is_expired"]:
                    raise Refusal("proposal_expired")
                doc = connection.execute(
                    "SELECT owner_account, tombstoned, erased, review_paused, digestion_state, quarantine_sha256"
                    " FROM rb_documents.documents WHERE deployment_id=%s AND ref=%s FOR UPDATE",
                    (dep, ref),
                ).fetchone()
                if doc is None or doc["tombstoned"] or doc["erased"]:
                    raise Refusal("revision_conflict")
                if doc["owner_account"] != p["account"]:
                    raise Refusal("not_released_by_owner")
                if (not doc["review_paused"] and doc["digestion_state"] != "quarantined") or not doc["quarantine_sha256"]:
                    raise Refusal("revision_conflict")
                released_sha = doc["quarantine_sha256"]
                connection.execute(
                    "UPDATE rb_documents.documents SET review_paused=false, released_sha256=%s"
                    " WHERE deployment_id=%s AND ref=%s",
                    (released_sha, dep, ref),
                )
                connection.execute(
                    "INSERT INTO rb_jobs.outbox(id,effect_kind) VALUES(%s,%s)",
                    (str(uuid.uuid4()), doc_digest_kind(dep, ref)),
                )
                connection.execute(
                    "UPDATE rb_governor.document_proposals SET state='committed', sample=NULL, original_filename=NULL"
                    " WHERE deployment_id=%s AND proposal_id=%s",
                    (dep, p["proposal_id"]),
                )
                state_ledger.write_event(event, connection)
                return released_sha
        except Refusal:
            raise
        except AuditUnavailable:
            raise Refusal("unavailable") from None
        except Exception as error:
            code = sqlstate(error)
            if code in ERASURE_STATES:
                raise Refusal("target_not_writable") from None
            raise Refusal("unavailable", reason="store_unavailable") from None
        finally:
            connection.close()

class PgState:
    """write_proposals, write_jti and the write ledger in PostgreSQL (schema rb_governor), for the native target.

    The same interface as governor._SqliteState. Every storage failure is AuditUnavailable: the Governor answers
    `unavailable` and writes nothing (fail closed, RB-11 C.8 step 4)."""

    COLUMNS = ("id", "sub", "account", "op", "ref", "ref_sha256", "content_sha256", "byte_length", "note_type", "title",
               "target_cid", "target_kind", "store_compartment", "project", "task", "expected_revision",
               "expected_version", "revision_of_ref", "basis_json", "digest", "generation", "created", "expires",
               "basis_kind")     # basis_kind: proposed migration 0024_governor_basis_kind (E854)

    def __init__(self, store, control):
        self.store, self.control = store, control

    def _tx(self, body):
        try:
            with self.store.writer() as c:
                with c.transaction():
                    return body(c)
        except AuditUnavailable:
            raise
        except Exception as error:
            if type(error).__name__ == "Refusal":
                raise
            raise AuditUnavailable("governor state unavailable") from None

    def claim_jti(self, jti, exp, now):
        dep = self.store.store_deployment

        def body(c):
            c.execute("DELETE FROM rb_governor.jti WHERE deployment_id=%s AND exp+10<%s", (dep, now))
            return c.execute("INSERT INTO rb_governor.jti(deployment_id,jti,exp) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING"
                             " RETURNING jti", (dep, jti, exp)).fetchone() is not None
        return self._tx(body)

    def open_counts(self, account, now):
        dep = self.store.store_deployment

        def body(c):
            row = c.execute("SELECT count(*) FILTER (WHERE account=%s) AS mine, count(*) AS total FROM rb_governor.proposals"
                            " WHERE deployment_id=%s AND status='open' AND expires>%s", (account, dep, now)).fetchone()
            return row["mine"], row["total"]
        return self._tx(body)

    def insert_proposal(self, values, event):
        dep = self.store.store_deployment
        row = [values[k] for k in self.COLUMNS]       # byte_length is the true rendered length (E813)

        def body(c):
            c.execute("INSERT INTO rb_governor.proposals(deployment_id," + ",".join(self.COLUMNS) + ") VALUES(%s," +
                      ",".join("%s::jsonb" if k == "basis_json" else "%s" for k in self.COLUMNS) + ")", [dep, *row])
            self.write_event(event, c)
        self._tx(body)

    def load(self, pid):
        if not isinstance(pid, str) or not _UUID.fullmatch(pid):
            return None
        dep = self.store.store_deployment

        def body(c):
            row = c.execute("SELECT * FROM rb_governor.proposals WHERE deployment_id=%s AND id=%s", (dep, pid)).fetchone()
            return dict(row) if row else None
        row = self._tx(body)
        if row is None:
            return None
        row["id"], row["store_compartment"] = str(row["id"]), str(row["store_compartment"])
        row["basis_json"] = json.dumps(row["basis_json"])
        row["result_json"] = None if row["result_json"] is None else json.dumps(row["result_json"])
        row["kf_path"] = row["kf_preview_id"] = row["ref"]
        row["kf_path_sha256"] = row["ref_sha256"]
        return row

    def set_digest(self, pid, digest, event):
        dep = self.store.store_deployment

        def body(c):
            c.execute("UPDATE rb_governor.proposals SET digest=%s WHERE deployment_id=%s AND id=%s", (digest, dep, pid))
            self.write_event(event, c)
        self._tx(body)

    def daily_commits(self, account, day):
        """Note commits plus document commits of `account` since `day`. A store whose documents table does not exist
        yet (the wheel serves before 0022 is applied) counts no documents: the count runs under its own savepoint and
        only undefined_table (42P01) is read as zero. Every other failure, a missing grant (42501) before
        provision-documents.sql included, stays AuditUnavailable (fail closed, RB-11 C.8 step 4) [RB batch 2 L1]."""
        dep = self.store.store_deployment

        def body(c):
            note_n = c.execute("SELECT count(*) AS n FROM rb_governor.proposals WHERE deployment_id=%s AND account=%s"
                               " AND committed>=%s", (dep, account, day)).fetchone()["n"]
            try:
                with c.transaction():
                    doc_n = c.execute("SELECT count(*) AS n FROM rb_documents.documents WHERE deployment_id=%s"
                                      " AND owner_account=%s AND created_at >= to_timestamp(%s)",
                                      (dep, account, day)).fetchone()["n"]
            except Exception as error:
                if sqlstate(error) != UNDEFINED_TABLE:
                    raise
                doc_n = 0
            return int(note_n) + int(doc_n)
        return self._tx(body)

    def close(self, pid, status):
        dep = self.store.store_deployment
        try:
            self._tx(lambda c: c.execute("UPDATE rb_governor.proposals SET status=%s WHERE deployment_id=%s AND id=%s"
                                         " AND status='open'", (status, dep, pid)))
        except AuditUnavailable:
            pass

    def unverified(self, pid, event):
        """A written note whose read-back failed: committed -> unverified (the write happened, C.8 step 6)."""
        dep = self.store.store_deployment

        def body(c):
            c.execute("UPDATE rb_governor.proposals SET status='unverified',result_json=NULL WHERE deployment_id=%s"
                      " AND id=%s AND status='committed'", (dep, pid))
            self.write_event(event, c)
        self._tx(body)

    def write_event(self, event, c=None):
        """One write ledger event (kind `write`, schema 2 since E854, Control's closed enums) appended to
        rb_governor.ledger (0024_governor_basis_kind admits schema 2 there; schema-1 rows stay as they are)."""
        Control.check_write_event(event)
        body = {"kind": "write", "schema_version": WRITE_EVENT_SCHEMA, **{k: event.get(k) for k in Control.WRITE_EVENT_FIELDS},
                **self.control.ledger_context()}
        if c is not None:
            return c.execute("SELECT rb_governor.append_event(%s,%s::jsonb) AS h",
                             (self.store.store_deployment, json.dumps(body))).fetchone()["h"]
        return self._tx(lambda conn: self.write_event(event, conn))

    def generation(self):
        return self.control.ledger_context()["generation"]
