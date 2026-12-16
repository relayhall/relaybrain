"""A recorded-shape stand-in for the RelayHall core's GET /reports and GET /tasks (tests only; loopback http).

Shapes follow the core's routes: GET /reports takes limit, offset, updated_since (inclusive), sort=updated_at, order,
include_archived, include_deleted and answers {success, reports, total, hasMore}; GET /reports/{id} answers
{success, report}; GET /tasks takes limit, offset, includeArchived and answers {success, tasks}; GET /tasks/{id}
answers {success, task}. Every request is recorded with its query and Authorization header; a missing or wrong bearer
is a 401. All data is synthetic.
"""
import datetime
import http.server
import json
import threading
import urllib.parse
import uuid


def _at(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def report_row(**fields):
    row = {"id": str(uuid.uuid4()), "title": "Synthetic report", "content": "synthetic body", "content_hash": None,
           "summary": None, "tags": [], "project_id": None, "project_name": None, "task_ids": [], "author": "agent",
           "author_unverified": "", "author_actor_id": None, "author_actor_name": "synthetic-agent", "origin": "api",
           "visibility": "default", "handover": None, "pinned": False, "status": "active",
           "created_at": "2026-10-26T09:00:00Z", "updated_at": "2026-10-26T09:00:00Z", "deleted_at": None}
    row.update(fields)
    return row


def task_row(**fields):
    row = {"id": str(uuid.uuid4()), "title": "Synthetic task", "description": "", "status": "todo", "priority": "normal",
           "subtasks": [], "tags": [], "project": None, "created": "2026-10-26T09:00:00Z", "updated": "2026-10-26T09:00:00Z"}
    row.update(fields)
    return row


class CoreStub:
    def __init__(self, token):
        self.token = token
        self.reports, self.tasks = [], []
        self.requests, self.post_requests, self.authorizations = [], [], []
        self.fail_with = None
        self.redirect_to = None
        self.swap_single = False
        self.v2_deployments = {}

    def configure_v2(self, deployment_id, approved_project_ids, *, enabled=True, protocol_version=2,
                     capability_token=None, recheck_cb=None):
        self.v2_deployments[deployment_id] = {
            "enabled": enabled,
            "protocolVersion": protocol_version,
            "capabilityToken": capability_token or f"cap-{deployment_id}",
            "approvedProjects": [{"projectId": pid, "compartmentId": pid} for pid in approved_project_ids],
            "ledger": [],
            "heads": {},
            "acks": [],
            "broker_refusals": {},
            "recheck_cb": recheck_cb,
        }
        return self.v2_deployments[deployment_id]

    def record_v2_decision(self, deployment_id, kind, object_id, decision, project_id, source_revision,
                           projection=None, removal_reason=None):
        dep = self.v2_deployments[deployment_id]
        seq = len(dep["ledger"]) + 1
        entry = {
            "id": str(uuid.uuid4()),
            "deploymentId": deployment_id,
            "kind": kind,
            "objectId": object_id,
            "decisionSeq": seq,
            "decision": decision,
            "projectId": project_id,
            "compartmentId": project_id if decision == "publish" else None,
            "sourceRevision": source_revision,
            "payloadDigest": "digest-" + source_revision,
            "policyGeneration": 1,
            "removalReason": removal_reason,
            "signedDecision": "signed-" + str(seq),
            "outboxState": "pending",
            "createdAt": "2026-12-14T00:00:00Z",
        }
        dep["ledger"].append({"decision": entry, "projection": projection if decision == "publish" else None})
        dep["heads"][(kind, object_id)] = (entry, projection if decision == "publish" else None)
        return entry

    def __enter__(self):
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, payload=None, raw=None, headers=()):
                body = raw if raw is not None else json.dumps(payload).encode()
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parts = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(parts.query)
                stub.requests.append((parts.path, query))
                stub.authorizations.append(self.headers.get("Authorization"))
                if stub.redirect_to is not None:
                    return self.answer(302, raw=b"", headers=(("Location", stub.redirect_to),))
                if stub.fail_with is not None:
                    return self.answer(stub.fail_with[0], raw=stub.fail_with[1])
                if self.headers.get("Authorization") != "Bearer " + stub.token:
                    return self.answer(401, {"success": False})
                one = lambda name: query.get(name, [None])[0]
                limit, offset = int(one("limit") or 10), int(one("offset") or 0)
                if parts.path == "/reports":
                    rows = list(stub.reports)
                    if one("updated_since"):
                        since = _at(one("updated_since"))
                        rows = [r for r in rows if _at(r["updated_at"]) >= since]
                    if one("include_archived") != "true":
                        rows = [r for r in rows if r["status"] != "archived"]
                    if one("include_deleted") != "true":
                        rows = [r for r in rows if not r["deleted_at"]]
                    rows.sort(key=lambda r: (_at(r["updated_at"]), r["id"]))
                    page = rows[offset:offset + limit]
                    return self.answer(200, {"success": True, "reports": page, "total": len(rows),
                                             "hasMore": offset + limit < len(rows)})
                if parts.path == "/tasks":
                    rows = list(stub.tasks)
                    if one("includeArchived") != "true":
                        rows = [r for r in rows if r["status"] != "archived"]
                    return self.answer(200, {"success": True, "tasks": rows[offset:offset + limit]})
                for prefix, rows, key in (("/reports/", stub.reports, "report"), ("/tasks/", stub.tasks, "task")):
                    if parts.path.startswith(prefix):
                        wanted = parts.path[len(prefix):]
                        found = [r for r in rows if r["id"] == wanted]
                        if not found:
                            return self.answer(404, {"success": False})
                        row = dict(found[0])
                        if stub.swap_single:
                            row["id"] = str(uuid.uuid4())
                        return self.answer(200, {"success": True, key: row})
                return self.answer(404, {"success": False})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                parts = urllib.parse.urlsplit(self.path)
                stub.post_requests.append((parts.path, body))
                stub.authorizations.append(self.headers.get("Authorization"))
                if stub.redirect_to is not None:
                    return self.answer(302, raw=b"", headers=(("Location", stub.redirect_to),))
                if stub.fail_with is not None:
                    return self.answer(stub.fail_with[0], raw=stub.fail_with[1])
                if self.headers.get("Authorization") != "Bearer " + stub.token:
                    return self.answer(401, {"success": False})
                dep_id = body.get("deploymentId")
                dep = stub.v2_deployments.get(dep_id)
                if parts.path == "/board-publication/contract":
                    if not dep or not dep["enabled"]:
                        return self.answer(404, {"success": False, "code": "BOARD_PUBLICATION_INACTIVE"})
                    return self.answer(200, {
                        "success": True,
                        "protocolVersion": dep["protocolVersion"],
                        "audience": "project",
                        "releaseAuthorization": "current",
                        "deploymentId": dep_id,
                        "sourceId": str(uuid.UUID(int=99)),
                        "connectorPrincipalId": str(uuid.UUID(int=98)),
                        "policyGeneration": 1,
                        "approvedProjects": dep["approvedProjects"],
                        "expiresAt": "2026-12-15T00:00:00Z",
                        "capabilityToken": dep["capabilityToken"],
                    })
                if not dep or not dep["enabled"]:
                    return self.answer(404, {"success": False, "code": "BOARD_PUBLICATION_INACTIVE"})
                cap = self.headers.get("x-board-capability") or body.get("capabilityToken")
                if parts.path == "/board-publication/reconcile":
                    if cap != dep["capabilityToken"]:
                        return self.answer(403, {"success": False})
                    if dep["recheck_cb"] is not None and body.get("knownRefs"):
                        dep["recheck_cb"](dep, body.get("knownRefs"))
                    after_seq = int(body.get("afterSeq") or 0)
                    limit = min(int(body.get("limit") or 100), 100)
                    matches = [d for d in dep["ledger"] if d["decision"]["decisionSeq"] > after_seq]
                    page = matches[:limit]
                    next_seq = page[-1]["decision"]["decisionSeq"] if page else after_seq
                    return self.answer(200, {
                        "success": True,
                        "protocolVersion": 2,
                        "deploymentId": dep_id,
                        "cursorSeq": after_seq,
                        "nextCursorSeq": next_seq,
                        "truncated": len(matches) > limit,
                        "decisions": page,
                    })
                if parts.path == "/board-publication/acks":
                    if cap != dep["capabilityToken"]:
                        return self.answer(403, {"success": False})
                    ids = list(body.get("decisionIds") or [])
                    dep["acks"].extend(ids)
                    return self.answer(200, {"success": True, "acked": len(ids)})
                if parts.path.startswith("/board-publication/decisions/"):
                    if cap != dep["capabilityToken"]:
                        return self.answer(403, {"success": False})
                    rest = parts.path[len("/board-publication/decisions/"):]
                    kind, _, obj_id = rest.partition("/")
                    found = dep["heads"].get((kind, obj_id))
                    if not found:
                        entry = {
                            "id": str(uuid.uuid4()), "deploymentId": dep_id, "kind": kind, "objectId": obj_id,
                            "decisionSeq": 1, "decision": "withdraw", "projectId": None, "compartmentId": None,
                            "sourceRevision": "missing", "payloadDigest": None, "policyGeneration": 1,
                            "removalReason": "not_found", "signedDecision": "signed-missing",
                            "outboxState": "pending", "createdAt": "2026-12-14T00:00:00Z",
                        }
                        return self.answer(200, {"success": True, "protocolVersion": 2, "boardPublication": entry, "projection": None})
                    entry, proj = found
                    return self.answer(200, {"success": True, "protocolVersion": 2, "boardPublication": entry, "projection": proj})
                if parts.path == "/board-publication/broker/get":
                    kind, obj_id, expected_rev = body.get("kind"), body.get("objectId"), body.get("expectedRevision")
                    refusal = dep["broker_refusals"].get((kind, obj_id))
                    if refusal is not None:
                        st, reason = refusal
                        return self.answer(st, {"success": False, "ok": False, "refused": reason})
                    found = dep["heads"].get((kind, obj_id))
                    approved_ids = {p["projectId"] for p in dep["approvedProjects"]}
                    if not found or found[0]["decision"] != "publish" or found[0]["projectId"] not in approved_ids:
                        return self.answer(403, {"success": False, "ok": False, "refused": "not_authorized"})
                    entry, proj = found
                    if expected_rev and expected_rev != entry["sourceRevision"]:
                        return self.answer(403, {"success": False, "ok": False, "refused": "not_authorized"})
                    return self.answer(200, {
                        "success": True,
                        "ok": True,
                        "deploymentId": dep_id,
                        "sourceId": str(uuid.UUID(int=99)),
                        "kind": kind,
                        "objectId": obj_id,
                        "projectId": entry["projectId"],
                        "compartmentId": entry["compartmentId"],
                        "sourceRevision": entry["sourceRevision"],
                        "payloadDigest": entry["payloadDigest"],
                        "authzGeneration": 1,
                        "projection": proj,
                    })
                return self.answer(404, {"success": False})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
