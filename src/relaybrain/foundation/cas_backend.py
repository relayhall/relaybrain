"""Content-addressed storage backends (`LocalFsCasBackend`, `S3CasBackend`) and strict Rule `R-d` gate.

Per DESIGN-DRAFT-v1 Â§B.2.2 (`Q5 â˜…` & `B4` closed):
- Local filesystem CAS remains the default for single-node/compose deployments (`LocalFsCasBackend`).
- S3/MinIO object storage (`S3CasBackend`) uses pure stdlib AWS SigV4 signing over `http.client` with strict
  Rule `R-d` physical-erasure enforcement:
  1. `GetBucketVersioning` MUST contain no `<Status>` element (both `Enabled` and `Suspended` are refused);
  2. `GetObjectLockConfiguration` MUST return `404 ObjectLockConfigurationNotFoundError` (`200` refused);
  3. `GetBucketReplication` MUST return `404 ReplicationConfigurationNotFoundError` (`200` refused);
  4. Erasure step `'cas'` uses `ListObjectVersions(Prefix=exact_key)` to prove ZERO `<Version>` and
     ZERO `<DeleteMarker>` entries remain before recording `cas` erased (`DeleteObject` only is insufficient).

Credentials are read by path (`access_id_file`, `secret_access_file`) per request or safely without leaking
secret material into `__repr__`, logs, or exceptions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import os
from pathlib import Path
import ssl
import threading
import typing
from typing import Protocol, runtime_checkable
import urllib.parse
import xml.etree.ElementTree as ET


class CasError(RuntimeError):
    """Base error for CAS backend operations."""


class CasPolicyRefused(CasError):
    """Rule `R-d` or S3 bucket posture prevents truthful physical erasure."""


class CasErasureIncomplete(CasError):
    """Object versions or delete markers still remain after CAS deletion."""


class CasCorruptError(CasError):
    """Retrieved object bytes failed SHA-256 verification."""


@runtime_checkable
class CasBackend(Protocol):
    def verify_r_d(self) -> None: ...
    def cas_usable(self) -> bool: ...
    def put(self, digest: str, data: bytes) -> None: ...
    def get(self, digest: str) -> bytes: ...
    def exists(self, digest: str) -> bool: ...
    def delete_verified(self, digest: str) -> bool: ...


def _validate_digest(digest: str) -> str:
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid sha256 digest")
    return digest


class LocalFsCasBackend:
    """POSIX local directory CAS backend (supports flat `<digest>` and sharded `sha256/aa/bb/<digest>`)."""

    def __init__(self, root_dir: str | Path) -> None:
        self.root = Path(root_dir)

    def _sharded_path(self, digest: str) -> Path:
        return self.root / "sha256" / digest[:2] / digest[2:4] / digest

    def _flat_path(self, digest: str) -> Path:
        return self.root / digest

    def _locate(self, digest: str) -> Path | None:
        digest = _validate_digest(digest)
        for p in (self._sharded_path(digest), self._flat_path(digest)):
            if os.path.lexists(p):
                if os.path.islink(p):
                    raise CasPolicyRefused(f"symlink in CAS directory: {digest}")
                return p
        return None

    def verify_r_d(self) -> None:
        if os.path.islink(self.root):
            raise CasPolicyRefused("CAS root must not be a symlink")
        if not self.root.is_dir():
            raise CasPolicyRefused("CAS root directory does not exist")

    def cas_usable(self) -> bool:
        try:
            self.verify_r_d()
            return os.access(self.root, os.R_OK)
        except Exception:
            return False

    def put(self, digest: str, data: bytes) -> None:
        digest = _validate_digest(digest)
        if hashlib.sha256(data).hexdigest() != digest:
            raise CasCorruptError("digest mismatch on put")
        target = self._sharded_path(digest)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".tmp-{digest}-{os.getpid()}-{threading.get_ident()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)

    def get(self, digest: str) -> bytes:
        p = self._locate(digest)
        if p is None:
            raise FileNotFoundError(digest)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(p, flags)
        try:
            chunks = []
            while True:
                b = os.read(fd, 65536)
                if not b:
                    break
                chunks.append(b)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        if hashlib.sha256(data).hexdigest() != digest:
            raise CasCorruptError(f"corrupt CAS object {digest}")
        return data

    def exists(self, digest: str) -> bool:
        return self._locate(digest) is not None

    def delete_verified(self, digest: str) -> bool:
        digest = _validate_digest(digest)
        removed = False
        for p in (self._sharded_path(digest), self._flat_path(digest)):
            if os.path.lexists(p):
                if os.path.islink(p):
                    raise CasPolicyRefused(f"symlink in CAS directory: {digest}")
                os.unlink(p)
                removed = True
        if self._locate(digest) is not None:
            raise CasErasureIncomplete(f"CAS object still present after deletion: {digest}")
        return removed


@dataclass(frozen=True)
class S3CasConfig:
    endpoint: str
    bucket: str
    prefix: str
    region: str
    access_id_file: str
    secret_access_file: str
    ca_file: str | None = None
    timeout_seconds: float = 10.0

    def __repr__(self) -> str:
        return f"S3CasConfig(endpoint={self.endpoint!r}, bucket={self.bucket!r}, prefix={self.prefix!r}, region={self.region!r})"


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_access: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_access).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_child_text(root: ET.Element, name: str) -> str | None:
    for elem in root.iter():
        if _xml_local_name(elem.tag) == name:
            return (elem.text or "").strip()
    return None


def _parse_s3_error_code(body: bytes) -> str:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return ""
    return _xml_child_text(root, "Code") or ""


class S3CasBackend:
    """Stateless AWS SigV4 S3/MinIO CAS backend enforcing strict Rule `R-d`."""

    def __init__(self, config: S3CasConfig, *, client=None) -> None:
        self.config = config
        self._endpoint = config.endpoint.rstrip("/")
        parsed = urllib.parse.urlparse(self._endpoint)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("invalid S3 endpoint")
        self._scheme = parsed.scheme
        self._host = parsed.netloc
        self._hostname = parsed.hostname or parsed.netloc
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._prefix = config.prefix.strip("/")
        self._external_client = client
        self._ssl_ctx: ssl.SSLContext | None = None
        if self._scheme == "https":
            self._ssl_ctx = ssl.create_default_context(cafile=config.ca_file) if config.ca_file else ssl.create_default_context()
            self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def close(self) -> None:
        return None

    def _read_creds(self) -> tuple[str, str]:
        ak = Path(self.config.access_id_file).read_text("utf-8").strip()
        sk = Path(self.config.secret_access_file).read_text("utf-8").strip()
        if not ak or not sk:
            raise CasPolicyRefused("empty S3 credentials")
        return ak, sk

    def _object_key(self, digest: str) -> str:
        digest = _validate_digest(digest)
        rel = f"sha256/{digest[:2]}/{digest[2:4]}/{digest}"
        return f"{self._prefix}/{rel}" if self._prefix else rel

    def _request(
        self,
        method: str,
        key_path: str = "",
        query_params: dict[str, str | None] | None = None,
        payload: bytes = b"",
    ):
        ak, sk = self._read_creds()
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        # Path-style URL: {base_path}/{bucket}[/{key_path}]
        raw_path = f"{self._base_path}/{self.config.bucket}"
        if key_path:
            raw_path = f"{raw_path}/{key_path}"
        canonical_uri = urllib.parse.quote(raw_path, safe="/-_.~")

        items = []
        for k, v in sorted((query_params or {}).items()):
            ek = urllib.parse.quote(k, safe="-_.~")
            ev = "" if v is None else urllib.parse.quote(str(v), safe="-_.~")
            items.append((ek, ev))
        canonical_querystring = "&".join(f"{k}={v}" for k, v in items)

        payload_hash = hashlib.sha256(payload).hexdigest()
        headers_to_sign = {
            "host": self._host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted(headers_to_sign.items()))
        signed_headers = ";".join(sorted(headers_to_sign))
        canonical_request = "\n".join([
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ])
        credential_scope = f"{date_stamp}/{self.config.region}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ])
        signing_key = _sigv4_signing_key(sk, date_stamp, self.config.region)
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={ak}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        headers = {
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "Authorization": auth_header,
        }
        url = f"{self._endpoint}/{self.config.bucket}" + (f"/{urllib.parse.quote(key_path, safe='/-_.~')}" if key_path else "")
        if canonical_querystring:
            url = f"{url}?{canonical_querystring}"
        if self._external_client is not None:
            return self._external_client.request(method.upper(), url, headers=headers, content=payload if payload else None)
        path_with_query = canonical_uri + (f"?{canonical_querystring}" if canonical_querystring else "")
        conn = (
            http.client.HTTPSConnection(self._hostname, self._port, timeout=self.config.timeout_seconds, context=self._ssl_ctx)
            if self._scheme == "https"
            else http.client.HTTPConnection(self._hostname, self._port, timeout=self.config.timeout_seconds)
        )
        try:
            conn.request(method.upper(), path_with_query, body=payload if payload else None, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
        finally:
            conn.close()
        return type("_Resp", (), {"status_code": resp.status, "content": body})()

    def verify_r_d(self) -> None:
        """Fail closed unless bucket versioning is NEVER enabled (neither Enabled nor Suspended),
        Object Lock is absent, and Replication is absent."""
        # 1. GetBucketVersioning
        r_ver = self._request("GET", "", {"versioning": None})
        if r_ver.status_code != 200:
            raise CasPolicyRefused(f"GetBucketVersioning refused with status {r_ver.status_code}")
        try:
            ver_root = ET.fromstring(r_ver.content)
        except ET.ParseError as err:
            raise CasPolicyRefused("GetBucketVersioning XML malformed") from err
        ver_status = _xml_child_text(ver_root, "Status")
        mfa_delete = _xml_child_text(ver_root, "MfaDelete")
        if ver_status is not None:
            raise CasPolicyRefused(f"bucket versioning must be unconfigured, found Status={ver_status!r}")
        if mfa_delete and mfa_delete.lower() == "enabled":
            raise CasPolicyRefused("bucket MfaDelete must not be Enabled")

        # 2. GetObjectLockConfiguration (must be absent -> 404 ObjectLockConfigurationNotFoundError)
        r_lock = self._request("GET", "", {"object-lock": None})
        if r_lock.status_code == 200:
            raise CasPolicyRefused("bucket Object Lock must not be enabled")
        if r_lock.status_code != 404 or _parse_s3_error_code(r_lock.content) != "ObjectLockConfigurationNotFoundError":
            raise CasPolicyRefused(f"GetObjectLockConfiguration unexpected status {r_lock.status_code}")

        # 3. GetBucketReplication (must be absent -> 404 ReplicationConfigurationNotFoundError)
        r_rep = self._request("GET", "", {"replication": None})
        if r_rep.status_code == 200:
            try:
                rep_root = ET.fromstring(r_rep.content)
            except ET.ParseError as err:
                raise CasPolicyRefused("GetBucketReplication XML malformed") from err
            if any(_xml_local_name(e.tag) in ("Rule", "Role") for e in rep_root.iter()):
                raise CasPolicyRefused("bucket replication must not be configured")
        elif r_rep.status_code != 404 or _parse_s3_error_code(r_rep.content) != "ReplicationConfigurationNotFoundError":
            raise CasPolicyRefused(f"GetBucketReplication unexpected status {r_rep.status_code}")

    def cas_usable(self) -> bool:
        try:
            self.verify_r_d()
            return True
        except Exception:
            return False

    def put(self, digest: str, data: bytes) -> None:
        digest = _validate_digest(digest)
        if hashlib.sha256(data).hexdigest() != digest:
            raise CasCorruptError("digest mismatch on put")
        key = self._object_key(digest)
        r = self._request("PUT", key, payload=data)
        if r.status_code not in (200, 201, 204):
            raise CasError(f"S3 PUT refused ({r.status_code})")

    def get(self, digest: str) -> bytes:
        digest = _validate_digest(digest)
        key = self._object_key(digest)
        r = self._request("GET", key)
        if r.status_code == 404:
            raise FileNotFoundError(digest)
        if r.status_code != 200:
            raise CasError(f"S3 GET failed ({r.status_code})")
        if hashlib.sha256(r.content).hexdigest() != digest:
            raise CasCorruptError(f"S3 object sha256 mismatch for {digest}")
        return r.content

    def exists(self, digest: str) -> bool:
        digest = _validate_digest(digest)
        key = self._object_key(digest)
        r = self._request("HEAD", key)
        if r.status_code == 200:
            return True
        if r.status_code == 404:
            return False
        raise CasError(f"S3 HEAD failed ({r.status_code})")

    def _list_exact_key_versions(self, key: str) -> list[tuple[str, str, str]]:
        """Return all (entry_type, key, version_id) records for exact `key` across ListObjectVersions pages."""
        found: list[tuple[str, str, str]] = []
        key_marker: str | None = None
        version_id_marker: str | None = None
        while True:
            params: dict[str, str | None] = {"versions": None, "prefix": key}
            if key_marker:
                params["key-marker"] = key_marker
            if version_id_marker:
                params["version-id-marker"] = version_id_marker
            r = self._request("GET", "", params)
            if r.status_code != 200:
                raise CasError(f"S3 ListObjectVersions failed ({r.status_code})")
            try:
                root = ET.fromstring(r.content)
            except ET.ParseError as err:
                raise CasError("S3 ListObjectVersions malformed XML") from err
            for elem in root:
                tag = _xml_local_name(elem.tag)
                if tag in ("Version", "DeleteMarker"):
                    k = _xml_child_text(elem, "Key") or ""
                    vid = _xml_child_text(elem, "VersionId") or ""
                    if k == key:
                        found.append((tag, k, vid))
            truncated = (_xml_child_text(root, "IsTruncated") or "").lower() == "true"
            if not truncated:
                break
            next_km = _xml_child_text(root, "NextKeyMarker")
            next_vm = _xml_child_text(root, "NextVersionIdMarker")
            if not next_km:
                raise CasError("S3 ListObjectVersions truncated without NextKeyMarker")
            key_marker = next_km
            version_id_marker = next_vm
        return found

    def delete_verified(self, digest: str) -> bool:
        """Physically delete object AND confirm ListObjectVersions(Prefix=exact_key) returns 0 entries."""
        self.verify_r_d()
        key = self._object_key(digest)
        existing = self._list_exact_key_versions(key)
        deleted_any = bool(existing)
        r = self._request("DELETE", key)
        if r.status_code not in (200, 204, 404):
            raise CasError(f"S3 DELETE failed ({r.status_code})")
        for _kind, _k, vid in existing:
            if vid and vid != "null":
                rv = self._request("DELETE", key, {"versionId": vid})
                if rv.status_code not in (200, 204, 404):
                    raise CasError(f"S3 DELETE versionId failed ({rv.status_code})")
        remaining = self._list_exact_key_versions(key)
        if remaining:
            raise CasErasureIncomplete(f"Rule R-d violation: {len(remaining)} object version(s)/marker(s) remain for {key}")
        return deleted_any
