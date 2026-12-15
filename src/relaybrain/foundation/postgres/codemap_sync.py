"""Verified lifecycle snapshot -> rb_codemap & codemap-service synchronization (E1545 Step 5)."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import stat
import threading
from typing import Any, Callable
from urllib.parse import urlparse, urlunparse
import uuid

from ...lifecycle import build_codemap_snapshot_slice
from .codemap_client import CodemapClientError, CodemapSecretInvalidError, CodemapUdsClient, load_codemap_hmac_secret

_LOG = logging.getLogger("relaybrain.codemap_sync")


def sanitize_repo_url(url: str) -> str:
    """Strip passwords, query tokens, and fragments from a repository URL for safe rb_codemap persistence."""
    if "://" not in url:
        return url.split("?", 1)[0].split("#", 1)[0]
    parsed = urlparse(url)
    host = parsed.hostname or ""
    netloc = host
    if parsed.port is not None:
        netloc = f"{host}:{parsed.port}"
    if parsed.username:
        netloc = f"{parsed.username}@{netloc}"
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def resolve_repository_compartments(connection, deployment_id: str, repo_ids: list[str] | tuple[str, ...]) -> dict[str, str]:
    """Resolve repository UUID -> rb_authority.compartments.id UUID inside a read-only transaction."""
    ids = [str(r) for r in repo_ids if r]
    if not ids:
        return {}
    stable_ids = [f"repo:{rid}" for rid in ids]
    out: dict[str, str] = {}
    with connection.transaction():
        cur = connection.cursor()
        try:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SET LOCAL lock_timeout = '1000ms'")
            cur.execute("SET LOCAL statement_timeout = '2000ms'")
            cur.execute(
                """
                SELECT stable_id, id::text AS compartment_id
                FROM rb_authority.compartments
                WHERE deployment_id = %s::uuid
                  AND kind = 'repository'
                  AND stable_id = ANY(%s::text[])
                """,
                (str(deployment_id), stable_ids),
            )
            for row in cur.fetchall():
                if isinstance(row, dict):
                    stable_id, comp_id = row["stable_id"], row["compartment_id"]
                else:
                    stable_id, comp_id = row[0], row[1]
                if isinstance(stable_id, str) and stable_id.startswith("repo:"):
                    out[stable_id[5:]] = str(comp_id)
        finally:
            cur.close()
    return out


def write_verified_snapshot_slice(path: str | Path, snapshot_slice: dict[str, Any]) -> bool:
    """Atomically write the verified CodeMap snapshot slice JSON (mode 0600, no symlink follow)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(snapshot_slice, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    try:
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise OSError("codemap snapshot target must not be a symlink")
        if stat.S_ISREG(st.st_mode) and (st.st_mode & 0o777) == 0o600:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags)
            try:
                existing = os.read(fd, len(raw) + 1)
            finally:
                os.close(fd)
            if existing == raw:
                return False
    except FileNotFoundError:
        pass

    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, target)
    return True


def reconcile_rb_codemap(connection, snapshot_slice: dict[str, Any], *, enqueue_new: bool = True) -> dict[str, int]:
    """Reconcile a verified snapshot slice directly into rb_codemap.repositories & rb_codemap.sync_jobs."""
    deployment_id = str(snapshot_slice["deployment_id"])
    repos = list(snapshot_slice.get("repositories") or ())
    with connection.transaction():
        cur = connection.cursor()
        try:
            cur.execute(
                """
                SELECT compartment_id::text, repository_id::text, url_sanitized, branch_mode,
                       pinned_default_branch, extra_branches, release_globs, max_tracked_branches, state
                FROM rb_codemap.repositories
                WHERE deployment_id = %s::uuid
                """,
                (deployment_id,),
            )
            existing_rows = cur.fetchall()
            existing_by_comp: dict[str, dict[str, Any]] = {}
            for r in existing_rows:
                if isinstance(r, dict):
                    cid = str(r["compartment_id"])
                    existing_by_comp[cid] = {
                        "repository_id": str(r["repository_id"]),
                        "url_sanitized": r["url_sanitized"],
                        "branch_mode": r["branch_mode"],
                        "pinned_default_branch": r["pinned_default_branch"],
                        "extra_branches": tuple(r["extra_branches"] or ()),
                        "release_globs": tuple(r["release_globs"] or ()),
                        "max_tracked_branches": int(r["max_tracked_branches"]),
                        "state": r["state"],
                    }
                else:
                    cid = str(r[0])
                    existing_by_comp[cid] = {
                        "repository_id": str(r[1]),
                        "url_sanitized": r[2],
                        "branch_mode": r[3],
                        "pinned_default_branch": r[4],
                        "extra_branches": tuple(r[5] or ()),
                        "release_globs": tuple(r[6] or ()),
                        "max_tracked_branches": int(r[7]),
                        "state": r[8],
                    }

            cur.execute(
                """
                SELECT compartment_id::text
                FROM rb_codemap.sync_jobs
                WHERE deployment_id = %s::uuid
                  AND status IN ('queued','deferred_ci_load','fetching','scanning','indexing')
                """,
                (deployment_id,),
            )
            open_comps = {
                str(r["compartment_id"] if isinstance(r, dict) else r[0])
                for r in cur.fetchall()
            }

            seen_comps: set[str] = set()
            upserted = 0
            enqueued = 0
            disabled = 0

            for repo in repos:
                comp_id = str(repo["compartment_id"])
                repo_id = str(repo["id"])
                project_id = str(repo.get("project_id") or "")
                owner_id = str(repo.get("owner_principal_id") or "")
                if not project_id or not owner_id:
                    raise ValueError(f"repository {repo_id} requires project_id and owner_principal_id for rb_codemap")
                seen_comps.add(comp_id)
                san_url = sanitize_repo_url(str(repo["url"]))
                branch_mode = str(repo.get("branch_mode") or "auto")
                branch = repo.get("branch")
                pinned = branch if branch_mode == "pinned" else None
                extra_branches = list(repo.get("extra_branches") or ())
                release_globs = list(repo.get("release_globs") or ())
                max_tracked = int(repo.get("max_tracked_branches", 3))
                interval_hours = int(repo.get("interval_hours", 24))
                quiet_window = repo.get("quiet_window")
                display_name = str(repo.get("display_name") or repo["label"])
                provider_type = str(repo.get("provider_type") or "git")
                cred_ref = repo.get("credential_ref")
                is_active = bool(repo.get("enabled", True)) and bool(repo.get("active", True)) and bool(repo.get("grants"))
                target_state = "active" if is_active else "disabled"

                cur.execute(
                    """
                    INSERT INTO rb_codemap.repositories (
                      deployment_id, compartment_id, repository_id, project_id, owner_principal_id,
                      display_name, url_sanitized, provider_type, credential_ref,
                      branch_mode, pinned_default_branch, extra_branches, release_globs,
                      max_tracked_branches, interval_hours, quiet_window, state, updated_at
                    ) VALUES (
                      %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                      %s, %s, %s, %s,
                      %s, %s, %s::text[], %s::text[],
                      %s, %s, %s, %s, now()
                    )
                    ON CONFLICT (deployment_id, compartment_id) DO UPDATE SET
                      repository_id = EXCLUDED.repository_id,
                      project_id = EXCLUDED.project_id,
                      owner_principal_id = EXCLUDED.owner_principal_id,
                      display_name = EXCLUDED.display_name,
                      url_sanitized = EXCLUDED.url_sanitized,
                      provider_type = EXCLUDED.provider_type,
                      credential_ref = EXCLUDED.credential_ref,
                      branch_mode = EXCLUDED.branch_mode,
                      pinned_default_branch = EXCLUDED.pinned_default_branch,
                      extra_branches = EXCLUDED.extra_branches,
                      release_globs = EXCLUDED.release_globs,
                      max_tracked_branches = EXCLUDED.max_tracked_branches,
                      interval_hours = EXCLUDED.interval_hours,
                      quiet_window = EXCLUDED.quiet_window,
                      state = EXCLUDED.state,
                      updated_at = now()
                    """,
                    (
                        deployment_id, comp_id, repo_id, project_id, owner_id,
                        display_name, san_url, provider_type, cred_ref,
                        branch_mode, pinned, extra_branches, release_globs,
                        max_tracked, interval_hours, quiet_window, target_state,
                    ),
                )
                upserted += 1

                prev = existing_by_comp.get(comp_id)
                policy_changed = prev is None or (
                    prev["url_sanitized"] != san_url
                    or prev["branch_mode"] != branch_mode
                    or prev["pinned_default_branch"] != pinned
                    or prev["extra_branches"] != tuple(extra_branches)
                    or prev["release_globs"] != tuple(release_globs)
                    or prev["max_tracked_branches"] != max_tracked
                    or prev["state"] != "active"
                )
                if not is_active:
                    disabled += 1
                    cur.execute(
                        """
                        UPDATE rb_codemap.sync_jobs
                        SET status = 'cancelled', finished_at = now()
                        WHERE deployment_id = %s::uuid AND compartment_id = %s::uuid
                          AND status IN ('queued','deferred_ci_load')
                        """,
                        (deployment_id, comp_id),
                    )
                elif enqueue_new and policy_changed and comp_id not in open_comps:
                    cur.execute(
                        """
                        INSERT INTO rb_codemap.sync_jobs (deployment_id, id, compartment_id, trigger_kind, status)
                        VALUES (%s::uuid, %s::uuid, %s::uuid, 'policy_change', 'queued')
                        """,
                        (deployment_id, str(uuid.uuid4()), comp_id),
                    )
                    open_comps.add(comp_id)
                    enqueued += 1

            for comp_id in existing_by_comp:
                if comp_id in seen_comps:
                    continue
                cur.execute(
                    """
                    UPDATE rb_codemap.repositories
                    SET state = 'unregistered', updated_at = now()
                    WHERE deployment_id = %s::uuid AND compartment_id = %s::uuid AND state <> 'unregistered'
                    """,
                    (deployment_id, comp_id),
                )
                cur.execute(
                    """
                    UPDATE rb_codemap.sync_jobs
                    SET status = 'cancelled', finished_at = now()
                    WHERE deployment_id = %s::uuid AND compartment_id = %s::uuid
                      AND status IN ('queued','deferred_ci_load')
                    """,
                    (deployment_id, comp_id),
                )
                disabled += 1
        finally:
            cur.close()
    return {"upserted": upserted, "enqueued": enqueued, "disabled": disabled}


class CodemapLifecycleSyncer:
    """Delivers the verified CodeMap snapshot slice to codemap-service after PG lifecycle apply."""

    def __init__(
        self,
        *,
        deployment_id: str,
        uds_client: CodemapUdsClient | None = None,
        snapshot_file: str | None = None,
        guardian_socket: str | None = None,
        hmac_secret_file: str | None = None,
        expected_supervisor_uid: int | None = None,
        timeout_seconds: float = 5.0,
        pg_reconcile_conn_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.deployment_id = str(deployment_id)
        self._uds_client = uds_client
        self.snapshot_file = snapshot_file
        self.guardian_socket = guardian_socket
        self.hmac_secret_file = hmac_secret_file
        self.expected_supervisor_uid = expected_supervisor_uid
        self.timeout_seconds = float(timeout_seconds)
        self.pg_reconcile_conn_factory = pg_reconcile_conn_factory
        self._synced_digest: str | None = None
        self._synced_nonempty = False

    @classmethod
    def from_config(cls, deployment_id: str, codemap_cfg: dict[str, Any] | None) -> "CodemapLifecycleSyncer | None":
        if not isinstance(codemap_cfg, dict) or codemap_cfg.get("enabled") is not True:
            return None
        return cls(
            deployment_id=deployment_id,
            snapshot_file=codemap_cfg.get("snapshot_file"),
            guardian_socket=codemap_cfg.get("guardian_socket"),
            hmac_secret_file=codemap_cfg.get("hmac_secret_file"),
            expected_supervisor_uid=codemap_cfg.get("expected_supervisor_uid"),
            timeout_seconds=float(codemap_cfg.get("timeout_seconds", 5.0)),
        )

    def _get_uds_client(self) -> CodemapUdsClient | None:
        if self._uds_client is not None:
            return self._uds_client
        if not self.guardian_socket or not self.hmac_secret_file:
            return None
        try:
            secret = load_codemap_hmac_secret(self.hmac_secret_file)
        except CodemapSecretInvalidError as err:
            _LOG.warning("relaybrain-pg-lifecycle: codemap HMAC secret invalid (%s); skipping UDS sync", err.path_label)
            return None
        self._uds_client = CodemapUdsClient(
            socket_path=self.guardian_socket,
            deployment_id=self.deployment_id,
            hmac_secret=secret,
            timeout_seconds=self.timeout_seconds,
            expected_supervisor_uid=self.expected_supervisor_uid,
        )
        return self._uds_client

    def sync_after_apply(self, intake: Any, payload: dict[str, Any], digest: str, generation: int | None = None) -> bool:
        """Non-fatal best-effort CodeMap sync after a verified snapshot commits; never denies lifecycle."""
        has_codemap_section = any(k in payload for k in ("repositories", "forge_hosts", "forge_credentials"))
        if not has_codemap_section and not self._synced_nonempty:
            return False
        if self._synced_digest == digest:
            return True

        repos = list(payload.get("repositories") or ())
        conn = getattr(intake, "connection", None)
        if conn is None and repos:
            _LOG.warning("relaybrain-pg-lifecycle: codemap sync skipped (no DB connection to resolve compartment_id)")
            return False

        try:
            comp_map = resolve_repository_compartments(conn, self.deployment_id, [r["id"] for r in repos]) if repos else {}
            slice_doc = build_codemap_snapshot_slice(payload, self.deployment_id, comp_map, generation=generation)
        except Exception as err:
            _LOG.warning("relaybrain-pg-lifecycle: codemap snapshot slice preparation deferred (%s)", type(err).__name__)
            return False

        ok = True
        if self.snapshot_file:
            try:
                write_verified_snapshot_slice(self.snapshot_file, slice_doc)
            except Exception as err:
                ok = False
                _LOG.warning("relaybrain-pg-lifecycle: failed writing codemap snapshot file (%s)", type(err).__name__)

        client = self._get_uds_client()
        if client is not None:
            gen = slice_doc["generation"]
            try:
                client.call(
                    "/internal/codemap/lifecycle-sync",
                    slice_doc,
                    authorized_compartment_ids=(),
                    decision_id=f"lifecycle-gen-{gen}",
                    ttl_seconds=5,
                )
            except CodemapClientError as err:
                ok = False
                _LOG.warning("relaybrain-pg-lifecycle: codemap UDS lifecycle-sync deferred (%s: %s)", err.code, err)
        elif self.hmac_secret_file and self.guardian_socket:
            ok = False

        if self.pg_reconcile_conn_factory is not None:
            try:
                with self.pg_reconcile_conn_factory() as cm_conn:
                    reconcile_rb_codemap(cm_conn, slice_doc)
            except Exception as err:
                ok = False
                _LOG.warning("relaybrain-pg-lifecycle: codemap PG reconcile deferred (%s)", type(err).__name__)

        if ok:
            self._synced_digest = digest
            self._synced_nonempty = bool(repos)
        return ok
