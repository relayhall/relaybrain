"""The built-in RelayHall sources of the default store: Reports and Tasks (default store N5; design section 8.2, R-k).

Pull only: the connector reads RelayHall's REST API with its own read credential (`reports:read`, `tasks:read`; never
another principal's) and maps each item to a publication.Document or a publication.Tombstone. It reuses the mapping and
polling rules of the Knowledge Fabric's Reports connector (KF-B3) and Tasks connector (MM-7: "KF-B3 pattern over
GET /tasks with a separate tasks:read credential, paginated with explicit limit <= 100"):

- polling: Reports by keyset over (updated_at, id) from the watermark minus an overlap window, each page restarting at
  the last row's instant with the offset of rows already seen at that instant; include_archived and include_deleted,
  so archive and soft delete arrive as changes. Tasks have no updated_since: a sweep pages GET /tasks with limit <= 100
  (includeArchived=true) and yields the tasks whose `updated` is past the watermark minus the overlap. Every request is
  paced (PAUSE, 240 a minute at 0.25 s, under the core's 300 per 60 s);
- fail closed: an item reaches the store only when its visibility is in the shared allowlist (Reports; Tasks carry
  none), its project maps to a Compartment in the operator's project map, and no string anywhere in the row carries a
  private-scope marker or the connector's own credential. Otherwise it maps to a Tombstone ('withdrawn'), so content
  that was shared and then withdrawn leaves search; an item never seen is a no-op tombstone;
- state: archived -> Tombstone('archived'); a soft-deleted Report -> Tombstone('deleted'); 404 on a single read ->
  Tombstone('absent') (a hard delete only shows as absence, so absence is always confirmed by a single read);
- provenance: the document text is the item rendered as markdown (title, server-side metadata, body); categories
  `relayhall:report`, `relayhall:task`, and `relayhall:project`; refs `relayhall/report/<id>`, `relayhall/task/<id>`, and
  `relayhall/project/<id>`.

Transport: https, or plain http only to a loopback address (a core on the same host); no redirect is followed; the
credential is a `secret-ref:` resolved at call time and never appears in an exception, a log line or a document.
"""
import datetime
import ipaddress
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from ..foundation.postgres.publication import Document, Tombstone

PAGE_LIMIT = 100
PAUSE = 0.25
OVERLAP_SECONDS = 900
BODY_MAX = 4 * 1024 * 1024
REPORT_KIND, TASK_KIND, PROJECT_KIND = 'relayhall-report', 'relayhall-task', 'relayhall-project'
CATEGORIES = {
    REPORT_KIND: 'relayhall:report',
    TASK_KIND: 'relayhall:task',
    PROJECT_KIND: 'relayhall:project',
}
REF_PREFIX = {
    REPORT_KIND: 'relayhall/report/',
    TASK_KIND: 'relayhall/task/',
    PROJECT_KIND: 'relayhall/project/',
}
SHARED_VISIBILITIES = ('default',)
LOOPBACK_NAMES = ('localhost',)
PUBLICATION_CONTRACT_PATH = '/board-publication/contract'
PUBLICATION_RECONCILE_PATH = '/board-publication/reconcile'
PUBLICATION_ACKS_PATH = '/board-publication/acks'
PUBLICATION_DECISIONS_PREFIX = '/board-publication/decisions/'
PUBLICATION_BROKER_GET_PATH = '/board-publication/broker/get'
PUBLICATION_CONTRACT = {'protocolVersion': 2, 'audience': 'project', 'releaseAuthorization': 'current'}
RECONCILE_PAGE_LIMIT = 100
RECONCILE_KNOWN_REFS_MAX = 25


class ConnectorError(Exception):
    """A request failed; `reason` is a fixed word (never the server's text, never the credential)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConnectorError('redirect')


def _loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip('[]')).is_loopback
    except ValueError:
        return False


def check_base(base_url: object, plain_http_hosts=()) -> str:
    """The API base: https, or http to a loopback host or to a host the operator named in `plain_http_hosts` (a
    container-private name such as the core's compose service, reachable only on the deployment's own network); no
    query, fragment or credentials in it."""
    if not isinstance(base_url, str) or len(base_url) > 512 or any(c.isspace() or ord(c) < 32 for c in base_url):
        raise ConnectorError('base url')
    try:
        parts = urllib.parse.urlsplit(base_url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ConnectorError('base url') from None
    if (parts.scheme not in ('https', 'http') or not host or port == 0 or parts.query or parts.fragment
            or parts.username is not None or parts.password is not None):
        raise ConnectorError('base url')
    allowed = {h.lower() for h in plain_http_hosts if isinstance(h, str) and h}
    if parts.scheme == 'http' and not _loopback(host) and host.lower() not in allowed:
        raise ConnectorError('plain http only to a loopback or operator-named host')
    return base_url.rstrip('/')


class RelayHallClient:
    """GET-only JSON client of the core API under the connector's own credential."""

    def __init__(self, base_url: str, *, credential_ref: str, resolve_secret: Callable[[str], str], context=None,
                 timeout: float = 10.0, pause: float = PAUSE, sleep=time.sleep, clock=time.monotonic,
                 plain_http_hosts=()):
        self.base = check_base(base_url, plain_http_hosts)
        if not isinstance(credential_ref, str) or not credential_ref.startswith('secret-ref:'):
            raise ConnectorError('credential reference')
        self.credential_ref = credential_ref
        self.resolve_secret = resolve_secret
        if self.base.startswith('https:'):
            context = context or ssl.create_default_context()
            if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                raise ConnectorError('a verifying TLS context is required')
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=context),
        )
        self.timeout = timeout
        self.pause = pause
        self.sleep = sleep
        self.clock = clock
        self._last = None
        self.requests = 0

    def credential(self) -> str:
        try:
            token = self.resolve_secret(self.credential_ref)
        except Exception:
            token = None            # nothing of the resolver's failure is kept: it may quote the secret
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ConnectorError('credential unavailable')
        return token

    def _send(self, method: str, path: str, *, params: dict | None = None, payload: dict | None = None,
              headers: dict | None = None, allow_statuses=(404,)):
        if not path.startswith('/') or '..' in path:
            raise ConnectorError('path')
        query = ('?' + urllib.parse.urlencode(params)) if params else ''
        if self._last is not None and self.pause:
            wait = self.pause - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        req_headers = {'Authorization': 'Bearer ' + self.credential(), 'Accept': 'application/json'}
        if headers:
            req_headers.update(headers)
        data = None
        if payload is not None:
            req_headers['Content-Type'] = 'application/json'
            data = json.dumps(payload).encode('utf-8')
        request = urllib.request.Request(self.base + path + query, data=data, method=method, headers=req_headers)
        self.requests += 1
        try:
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    status, raw = response.status, response.read(BODY_MAX + 1)
            except urllib.error.HTTPError as error:
                status = error.code
                try:
                    raw = error.read(BODY_MAX + 1) if status in allow_statuses else b''
                finally:
                    error.close()
        except ConnectorError:
            raise
        except Exception:
            raise ConnectorError('transport') from None
        finally:
            self._last = self.clock()
        if status == 404:
            return 404, None
        if status != 200:
            if status in allow_statuses:
                if len(raw) > BODY_MAX:
                    return status, None
                try:
                    return status, (json.loads(raw.decode('utf-8')) if raw else None)
                except (UnicodeDecodeError, ValueError):
                    return status, None
            raise ConnectorError('status %d' % status if 100 <= status <= 599 else 'status')
        if len(raw) > BODY_MAX:
            raise ConnectorError('response too large')
        try:
            return 200, json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise ConnectorError('response not JSON') from None

    def get(self, path: str, params: dict | None = None):
        """(status, decoded JSON or None). 200 and 404 are answers; anything else is ConnectorError."""
        return self._send('GET', path, params=params)

    def post(self, path: str, payload: dict | None = None, *, headers: dict | None = None, allow_statuses=(404,)):
        """(status, decoded JSON or None) for Pilot v2 control-plane / broker endpoints."""
        return self._send('POST', path, payload=payload if payload is not None else {}, headers=headers,
                          allow_statuses=allow_statuses)


# ---- the operator's project map and the fail-closed policy ------------------------------------------------------------

@dataclass(frozen=True)
class Project:
    id: str
    name: str
    compartment: str          # the stable_id of the deployment's project Compartment


class ProjectMap:
    """RelayHall project (id, and name for Tasks, which carry only the name) -> the project Compartment's stable_id."""

    def __init__(self, projects):
        self.by_id, self.by_name = {}, {}
        for item in projects:
            if type(item) is not Project or not all(isinstance(v, str) and 0 < len(v) <= 256 for v in
                                                    (item.id, item.name, item.compartment)):
                raise ValueError('project map entry')
            if item.id in self.by_id or item.name in self.by_name:
                raise ValueError('project map: duplicate id or name')
            self.by_id[item.id], self.by_name[item.name] = item, item

    @classmethod
    def from_config(cls, rows):
        if not isinstance(rows, list):
            raise ValueError('project map shape')
        return cls([Project(r.get('id'), r.get('name'), r.get('compartment')) if isinstance(r, dict) else None for r in rows])


@dataclass(frozen=True)
class Policy:
    shared_visibilities: tuple = SHARED_VISIBILITIES
    private_markers: tuple = ()


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _carries_marker(row, markers, credential) -> bool:
    needles = [m.lower() for m in markers if isinstance(m, str) and m] + ([credential] if credential else [])
    for text in _strings(row):
        low = text.lower()
        for needle in needles:
            if (needle == credential and needle in text) or (needle != credential and needle in low):
                return True
    return False


def _id(value) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except ValueError:
        raise ConnectorError('item id') from None


def _line(label, value) -> str:
    return '%s: %s\n' % (label, str(value).replace('\n', ' ')) if value not in (None, '', []) else ''


def render_report(row: dict) -> str:
    text = '# %s\n\n' % str(row.get('title') or '').replace('\n', ' ')
    created = row.get('createdAt') or row.get('created_at')
    updated = row.get('updatedAt') or row.get('updated_at')
    text += _line('Project', row.get('project_name')) + _line('Author', row.get('author_actor_name')) + \
        _line('Tags', ', '.join(str(t) for t in row.get('tags') or [])) + _line('Created', created) + \
        _line('Updated', updated)
    if row.get('summary'):
        text += '\n## Summary\n\n%s\n' % row['summary']
    text += '\n%s\n' % (row.get('content') or '')
    return text


def render_task(row: dict) -> str:
    text = '# %s\n\n' % str(row.get('title') or '').replace('\n', ' ')
    created = row.get('createdAt') or row.get('created')
    updated = row.get('updatedAt') or row.get('updated')
    text += _line('Project', row.get('project')) + _line('Status', row.get('status')) + _line('Priority', row.get('priority')) + \
        _line('Tags', ', '.join(str(t) for t in row.get('tags') or [])) + _line('Created', created) + \
        _line('Updated', updated)
    if row.get('description'):
        text += '\n%s\n' % row['description']
    subtasks = [s for s in row.get('subtasks') or [] if isinstance(s, dict)]
    if subtasks:
        text += '\n## Subtasks\n\n'
        for s in subtasks:
            mark = 'x' if s.get('status') == 'completed' or s.get('completed') is True else ' '
            text += '- [%s] %s (%s)\n' % (mark, str(s.get('text') or '').replace('\n', ' '), s.get('status') or 'empty')
    # The core calls these `definitionOfDone` since the Task contract renamed them; older cores send `successCriteria`.
    raw = row.get('successCriteria') or row.get('definitionOfDone') or []
    criteria = [raw] if isinstance(raw, str) else [c for c in raw if isinstance(c, str)] if isinstance(raw, list) else []
    if criteria:
        text += '\n## Success criteria\n\n' + ''.join('- %s\n' % c.replace('\n', ' ') for c in criteria)
    return text


def render_project(row: dict) -> str:
    name = str(row.get('name') or row.get('title') or '').replace('\n', ' ')
    text = '# %s\n\n' % name
    created = row.get('createdAt') or row.get('created_at')
    updated = row.get('updatedAt') or row.get('updated_at')
    text += _line('Project', name) + _line('Status', row.get('status')) + \
        _line('Created', created) + _line('Updated', updated)
    if row.get('goal'):
        text += '\n## Goal\n\n%s\n' % row['goal']
    if row.get('description'):
        text += '\n## Description\n\n%s\n' % row['description']
    phases = [p for p in row.get('phases') or [] if isinstance(p, dict)]
    if phases:
        text += '\n## Phases\n\n'
        for phase in phases:
            pname = str(phase.get('name') or '').replace('\n', ' ')
            pstatus = str(phase.get('status') or '').replace('\n', ' ')
            pgoal = str(phase.get('goal') or '').replace('\n', ' ').strip()
            line = '- **%s** (%s)' % (pname, pstatus)
            if pgoal:
                line += ': %s' % pgoal
            text += line + '\n'
    charter = row.get('charter')
    if isinstance(charter, dict) and charter.get('content'):
        version = charter.get('version')
        heading = '## Charter (v%s)' % version if version is not None else '## Charter'
        text += '\n%s\n\n%s\n' % (heading, charter['content'])
    return text


def report_item(row: dict, projects: ProjectMap, policy: Policy, credential: str | None = None):
    """A Report row -> Document, or Tombstone (archived, deleted, withdrawn)."""
    ref = REF_PREFIX[REPORT_KIND] + _id(row.get('id'))
    if row.get('deleted_at'):
        return Tombstone(ref, 'deleted')
    if row.get('status') == 'archived':
        return Tombstone(ref, 'archived')
    project = projects.by_id.get(str(row.get('project_id') or ''))
    if row.get('visibility', 'default') not in policy.shared_visibilities or project is None or \
            _carries_marker(row, policy.private_markers, credential):
        return Tombstone(ref, 'withdrawn')
    title = str(row.get('title') or '').strip()[:1024] or ref
    return Document(ref, project.compartment, title, CATEGORIES[REPORT_KIND], 'text/markdown',
                    render_report(row).encode('utf-8'))


def task_item(row: dict, projects: ProjectMap, policy: Policy, credential: str | None = None):
    """A Task row -> Document, or Tombstone (archived, withdrawn)."""
    ref = REF_PREFIX[TASK_KIND] + _id(row.get('id'))
    if row.get('status') == 'archived':
        return Tombstone(ref, 'archived')
    project = projects.by_name.get(str(row.get('project') or ''))
    if project is None or _carries_marker(row, policy.private_markers, credential):
        return Tombstone(ref, 'withdrawn')
    title = str(row.get('title') or '').strip()[:1024] or ref
    return Document(ref, project.compartment, title, CATEGORIES[TASK_KIND], 'text/markdown', render_task(row).encode('utf-8'))


def project_item(row: dict, projects: ProjectMap, policy: Policy, credential: str | None = None):
    """A Project row -> Document, or Tombstone (archived, withdrawn)."""
    item_id = _id(row.get('id'))
    ref = REF_PREFIX[PROJECT_KIND] + item_id
    status = str(row.get('status') or '').lower()
    if status == 'archived':
        return Tombstone(ref, 'archived')
    pid = str(row.get('projectId') or item_id)
    project = projects.by_id.get(pid)
    if (
        status not in ('', 'active')
        or bool(row.get('is_hidden'))
        or project is None
        or _carries_marker(row, policy.private_markers, credential)
    ):
        return Tombstone(ref, 'withdrawn')
    title = str(row.get('name') or row.get('title') or '').strip()[:1024] or ref
    return Document(ref, project.compartment, title, CATEGORIES[PROJECT_KIND], 'text/markdown',
                    render_project(row).encode('utf-8'))


# ---- the source: changes (to enqueue) and fetch (to publish) ----------------------------------------------------------

@dataclass(frozen=True)
class Change:
    kind: str
    id: str
    marker: str             # the upstream updated timestamp: one change per (kind, id, marker)

    @property
    def effect_kind(self) -> str:
        return self.kind + '/' + self.id


def _instant(value) -> datetime.datetime:
    if not isinstance(value, str):
        raise ConnectorError('timestamp')
    try:
        parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ConnectorError('timestamp') from None
    if parsed.tzinfo is None:
        raise ConnectorError('timestamp')
    return parsed.astimezone(datetime.timezone.utc)


def _iso(instant: datetime.datetime) -> str:
    return instant.astimezone(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


class RelayHallSource:
    """Reports and Tasks of one core, under one credential, mapped through one project map."""

    def __init__(self, client: RelayHallClient, projects: ProjectMap, policy: Policy = Policy(), *,
                 kinds=(REPORT_KIND, TASK_KIND), overlap_seconds: int = OVERLAP_SECONDS, max_pages: int = 1000,
                 require_publication: bool = False, deployment_id: str | None = None):
        self.client, self.projects, self.policy = client, projects, policy
        if not set(kinds) <= {REPORT_KIND, TASK_KIND, PROJECT_KIND} or not kinds:
            raise ValueError('kinds')
        self.kinds = tuple(kinds)
        self.overlap = datetime.timedelta(seconds=overlap_seconds)
        self.max_pages = max_pages
        self.require_publication = require_publication
        self.deployment_id = deployment_id
        self._capability_token: str | None = None
        self._approved_project_ids: set[str] = set()
        self._pending_acks: list[str] = []

    def check_publication_contract(self):
        if not self.require_publication:
            return None
        if not isinstance(self.deployment_id, str) or not self.deployment_id:
            raise ConnectorError('board publication contract unavailable')
        status, body = self.client.post(PUBLICATION_CONTRACT_PATH, {'deploymentId': self.deployment_id})
        if (
            status != 200
            or not isinstance(body, dict)
            or type(body.get('protocolVersion')) is not int
            or body['protocolVersion'] != 2
            or body.get('audience') != 'project'
            or body.get('releaseAuthorization') != 'current'
            or body.get('deploymentId') != self.deployment_id
            or not isinstance(body.get('capabilityToken'), str)
            or not body['capabilityToken']
            or not isinstance(body.get('approvedProjects'), list)
        ):
            self._capability_token = None
            self._approved_project_ids = set()
            raise ConnectorError('board publication contract unavailable')
        approved = set()
        for entry in body['approvedProjects']:
            if not isinstance(entry, dict):
                continue
            pid = entry.get('projectId')
            cid = entry.get('compartmentId')
            if not isinstance(pid, str) or not isinstance(cid, str) or pid != cid:
                continue
            proj = self.projects.by_id.get(pid)
            if proj is not None and proj.id == proj.compartment:
                approved.add(pid)
        self._capability_token = body['capabilityToken']
        self._approved_project_ids = approved
        return body

    def _v2_reconcile_page(self, after_seq: int, known_refs: list[dict] | None = None) -> dict:
        payload = {
            'deploymentId': self.deployment_id,
            'capabilityToken': self._capability_token,
            'afterSeq': after_seq,
            'limit': RECONCILE_PAGE_LIMIT,
        }
        if known_refs is not None:
            payload['knownRefs'] = known_refs
        status, body = self.client.post(
            PUBLICATION_RECONCILE_PATH,
            payload,
            headers={'x-board-capability': self._capability_token},
        )
        if (
            status != 200
            or not isinstance(body, dict)
            or type(body.get('protocolVersion')) is not int
            or body['protocolVersion'] != 2
            or body.get('deploymentId') != self.deployment_id
            or not isinstance(body.get('decisions'), list)
            or type(body.get('nextCursorSeq')) is not int
        ):
            raise ConnectorError('board publication reconcile failed')
        return body

    def _parse_v2_changes(self, body: dict):
        changes, acks = [], []
        for item in body['decisions']:
            if not isinstance(item, dict) or not isinstance(item.get('decision'), dict):
                raise ConnectorError('response shape')
            dec = item['decision']
            kind_raw = dec.get('kind')
            if kind_raw == 'task':
                kind = TASK_KIND
            elif kind_raw == 'report':
                kind = REPORT_KIND
            elif kind_raw == 'project':
                kind = PROJECT_KIND
            else:
                raise ConnectorError('response shape')
            object_id = _id(dec.get('objectId'))
            seq = dec.get('decisionSeq')
            if type(seq) is not int:
                raise ConnectorError('response shape')
            dec_id = dec.get('id')
            if isinstance(dec_id, str):
                try:
                    acks.append(str(uuid.UUID(dec_id)))
                except ValueError:
                    pass
            if kind not in self.kinds:
                continue
            decision_action = dec.get('decision')
            if decision_action == 'publish' and dec.get('projectId') == dec.get('compartmentId') and \
                    dec.get('projectId') in self._approved_project_ids:
                marker = 'v2:%d:%s' % (seq, str(dec.get('sourceRevision') or ''))
            else:
                marker = 'v2:%d:withdraw' % seq
            changes.append(Change(kind, object_id, marker))
        return changes, acks

    def _v2_changes(self, state: dict):
        self.check_publication_contract()
        try:
            after_seq = int(state.get('v2_cursor_seq') or 0)
        except (TypeError, ValueError):
            raise ConnectorError('state') from None
        if after_seq < 0:
            raise ConnectorError('state')
        collected, ack_ids = [], []
        for _ in range(self.max_pages):
            body = self._v2_reconcile_page(after_seq)
            page_changes, page_acks = self._parse_v2_changes(body)
            collected.extend(page_changes)
            ack_ids.extend(page_acks)
            next_seq = body['nextCursorSeq']
            if next_seq < after_seq:
                raise ConnectorError('board publication reconcile failed')
            after_seq = next_seq
            if not body.get('truncated') or not body['decisions']:
                break
        else:
            raise ConnectorError('too many pages')
        self._pending_acks = list(dict.fromkeys(ack_ids))
        next_state = dict(state)
        next_state['v2_cursor_seq'] = str(after_seq)
        return list(dict.fromkeys(collected)), next_state

    def confirm_poll(self, state: dict) -> None:
        if not self.require_publication or not self._pending_acks or not self._capability_token:
            return
        pending = list(self._pending_acks)
        for idx in range(0, len(pending), RECONCILE_PAGE_LIMIT):
            chunk = pending[idx:idx + RECONCILE_PAGE_LIMIT]
            status, body = self.client.post(
                PUBLICATION_ACKS_PATH,
                {'deploymentId': self.deployment_id, 'capabilityToken': self._capability_token, 'decisionIds': chunk},
                headers={'x-board-capability': self._capability_token},
            )
            if status != 200 or not isinstance(body, dict) or type(body.get('acked')) is not int:
                raise ConnectorError('board publication ack failed')
        self._pending_acks = []

    def recheck_refs(self, refs, state: dict | None = None):
        """Pilot v2 bounded resync: refresh known live refs in batches of <= 25 via /board-publication/reconcile."""
        self.check_publication_contract()
        items = []
        seen = set()
        for kind, raw_id in refs:
            kind_name = ('task' if kind == TASK_KIND else 'report' if kind == REPORT_KIND
                         else 'project' if kind == PROJECT_KIND else None)
            if kind_name is None:
                continue
            ident = _id(raw_id)
            key = (kind_name, ident)
            if key not in seen:
                seen.add(key)
                items.append({'kind': kind_name, 'objectId': ident})
        after_seq = 0
        if isinstance(state, dict) and state.get('v2_cursor_seq') is not None:
            try:
                after_seq = max(0, int(state['v2_cursor_seq']))
            except (TypeError, ValueError):
                after_seq = 0
        changes, acks = [], []
        for idx in range(0, max(1, len(items)), RECONCILE_KNOWN_REFS_MAX):
            batch = items[idx:idx + RECONCILE_KNOWN_REFS_MAX]
            if not batch and idx > 0:
                break
            body = self._v2_reconcile_page(after_seq, known_refs=batch)
            page_changes, page_acks = self._parse_v2_changes(body)
            changes.extend(page_changes)
            acks.extend(page_acks)
            if body['nextCursorSeq'] >= after_seq:
                after_seq = body['nextCursorSeq']
            if not batch:
                break
        if acks and self._capability_token:
            for idx in range(0, len(acks), RECONCILE_PAGE_LIMIT):
                self.client.post(
                    PUBLICATION_ACKS_PATH,
                    {'deploymentId': self.deployment_id, 'capabilityToken': self._capability_token,
                     'decisionIds': acks[idx:idx + RECONCILE_PAGE_LIMIT]},
                    headers={'x-board-capability': self._capability_token},
                )
        return list(dict.fromkeys(changes))

    def _rows(self, payload, key):
        if not isinstance(payload, dict) or not isinstance(payload.get(key), list):
            raise ConnectorError('response shape')
        return [r for r in payload[key] if isinstance(r, dict)]

    def report_changes(self, watermark: str | None):
        """(changes, new watermark) of Reports updated at or after watermark - overlap, by keyset over (updated_at, id)."""
        since = None if watermark is None else _instant(watermark) - self.overlap
        changes, newest = [], None
        instant, offset = since, 0
        for _ in range(self.max_pages):
            params = {'limit': PAGE_LIMIT, 'offset': offset, 'sort': 'updated_at', 'order': 'asc',
                      'include_archived': 'true', 'include_deleted': 'true'}
            if instant is not None:
                params['updated_since'] = _iso(instant)
            status, payload = self.client.get('/reports', params)
            if status != 200:
                raise ConnectorError('reports listing')
            rows = self._rows(payload, 'reports')
            for row in rows:
                changes.append(Change(REPORT_KIND, _id(row.get('id')), str(row.get('updated_at'))))
                at = _instant(row.get('updated_at'))
                newest = at if newest is None or at > newest else newest
            if not rows or (len(rows) < PAGE_LIMIT and not payload.get('hasMore')):
                break
            last = _instant(rows[-1].get('updated_at'))
            same = sum(1 for r in rows if _instant(r.get('updated_at')) == last)
            offset = (offset + same) if instant == last else same
            instant = last
        else:
            raise ConnectorError('too many pages')
        unique = list(dict.fromkeys(changes))
        return unique, (_iso(newest) if newest is not None else watermark)

    def task_changes(self, watermark: str | None):
        """(changes, new watermark) of Tasks updated at or after watermark - overlap, by a paged sweep (no updated_since)."""
        since = None if watermark is None else _instant(watermark) - self.overlap
        changes, newest, offset = [], None, 0
        for _ in range(self.max_pages):
            status, payload = self.client.get('/tasks', {'limit': PAGE_LIMIT, 'offset': offset, 'includeArchived': 'true'})
            if status != 200:
                raise ConnectorError('tasks listing')
            rows = self._rows(payload, 'tasks')
            for row in rows:
                at = _instant(row.get('updated'))
                if since is None or at >= since:
                    changes.append(Change(TASK_KIND, _id(row.get('id')), str(row.get('updated'))))
                newest = at if newest is None or at > newest else newest
            if len(rows) < PAGE_LIMIT:
                break
            offset += len(rows)
        else:
            raise ConnectorError('too many pages')
        # The core gives the Tasks listing no sort order to page by, so the changes are ordered here, explicitly and
        # stably: by the upstream instant, then the id (one change per (kind, id, marker), duplicates dropped).
        ordered = sorted(dict.fromkeys(changes), key=lambda c: (_instant(c.marker), c.id))
        return ordered, (_iso(newest) if newest is not None else watermark)

    def changes(self, state: dict):
        """(changes, new state) for every configured kind; state stores the watermarks."""
        state = dict(state or {})
        if self.require_publication:
            return self._v2_changes(state)
        out = []
        for kind in self.kinds:
            if kind == PROJECT_KIND:
                continue
            found, mark = (self.report_changes if kind == REPORT_KIND else self.task_changes)(state.get(kind))
            out.extend(found)
            state[kind] = mark
        return out, state

    @staticmethod
    def _v2_tombstone(ref: str, reason: object) -> Tombstone:
        raw = str(reason or '').lower()
        if raw == 'deleted':
            return Tombstone(ref, 'deleted')
        if raw == 'archived':
            return Tombstone(ref, 'archived')
        if raw in ('absent', 'not_found'):
            return Tombstone(ref, 'absent')
        return Tombstone(ref, 'withdrawn')

    def _v2_fetch(self, kind: str, item: str):
        ref = REF_PREFIX[kind] + item
        obj_kind = 'report' if kind == REPORT_KIND else 'project' if kind == PROJECT_KIND else 'task'
        if self._capability_token is None:
            self.check_publication_contract()
        dec_path = PUBLICATION_DECISIONS_PREFIX + obj_kind + '/' + item
        status_d, dec_body = self.client.post(
            dec_path,
            {'deploymentId': self.deployment_id, 'capabilityToken': self._capability_token},
            headers={'x-board-capability': self._capability_token},
        )
        if status_d != 200 or not isinstance(dec_body, dict) or \
                type(dec_body.get('protocolVersion')) is not int or dec_body['protocolVersion'] != 2 or \
                not isinstance(dec_body.get('boardPublication'), dict):
            raise ConnectorError('board publication decision unavailable')
        bp = dec_body['boardPublication']
        if bp.get('kind') != obj_kind or str(bp.get('objectId') or '').lower() != item:
            raise ConnectorError('response shape')
        if bp.get('decision') != 'publish':
            return self._v2_tombstone(ref, bp.get('removalReason'))
        project_id = bp.get('projectId')
        compartment_id = bp.get('compartmentId')
        expected_rev = bp.get('sourceRevision')
        if (
            not isinstance(project_id, str)
            or project_id != compartment_id
            or project_id not in self._approved_project_ids
            or project_id not in self.projects.by_id
            or not isinstance(expected_rev, str)
            or not expected_rev
        ):
            return Tombstone(ref, 'withdrawn')
        project = self.projects.by_id[project_id]

        status_b, broker_body = self.client.post(
            PUBLICATION_BROKER_GET_PATH,
            {
                'deploymentId': self.deployment_id,
                'kind': obj_kind,
                'objectId': item,
                'expectedRevision': expected_rev,
            },
            allow_statuses=(403, 404, 503),
        )
        if status_b in (403, 404):
            return Tombstone(ref, 'withdrawn')
        if status_b == 503 or not isinstance(broker_body, dict):
            raise ConnectorError('broker release unavailable')
        if broker_body.get('ok') is not True:
            if broker_body.get('refused') == 'not_authorized':
                return Tombstone(ref, 'withdrawn')
            raise ConnectorError('broker release unavailable')
        projection = broker_body.get('projection')
        if (
            broker_body.get('deploymentId') != self.deployment_id
            or broker_body.get('kind') != obj_kind
            or str(broker_body.get('objectId') or '').lower() != item
            or broker_body.get('projectId') != project_id
            or broker_body.get('compartmentId') != compartment_id
            or broker_body.get('sourceRevision') != expected_rev
            or not isinstance(projection, dict)
            or str(projection.get('id') or '').lower() != item
        ):
            raise ConnectorError('response shape')
        credential = self.client.credential()
        if _carries_marker(projection, self.policy.private_markers, credential):
            return Tombstone(ref, 'withdrawn')
        if kind == REPORT_KIND:
            report_row_v2 = {
                **projection,
                'project_id': projection.get('projectId', project_id),
                'visibility': 'default',
            }
            return report_item(report_row_v2, ProjectMap([project]), self.policy, credential)
        if kind == PROJECT_KIND:
            project_row_v2 = {
                **projection,
                'projectId': projection.get('projectId', project_id),
            }
            return project_item(project_row_v2, ProjectMap([project]), self.policy, credential)
        task_row_v2 = {
            **projection,
            'project': project.name,
            'created': projection.get('createdAt'),
            'updated': projection.get('updatedAt'),
        }
        return task_item(task_row_v2, ProjectMap([project]), self.policy, credential)

    def fetch(self, effect_kind: str):
        """The item behind a job's effect_kind, read now: Document or Tombstone (404 is absence)."""
        kind, _, item = effect_kind.partition('/')
        if kind not in self.kinds:
            raise ConnectorError('effect kind')
        item = _id(item)
        if self.require_publication:
            return self._v2_fetch(kind, item)
        if kind == PROJECT_KIND:
            raise ConnectorError('project requires publication protocol')
        credential = self.client.credential()
        if kind == REPORT_KIND:
            status, payload = self.client.get('/reports/' + item)
            if status == 404:
                return Tombstone(REF_PREFIX[kind] + item, 'absent')
            row = payload.get('report') if isinstance(payload, dict) else None
            if not isinstance(row, dict) or _id(row.get('id')) != item:
                raise ConnectorError('response shape')
            return report_item(row, self.projects, self.policy, credential)
        status, payload = self.client.get('/tasks/' + item)
        if status == 404:
            return Tombstone(REF_PREFIX[kind] + item, 'absent')
        row = payload.get('task') if isinstance(payload, dict) and isinstance(payload.get('task'), dict) else payload
        if not isinstance(row, dict) or _id(row.get('id')) != item:
            raise ConnectorError('response shape')
        return task_item(row, self.projects, self.policy, credential)
