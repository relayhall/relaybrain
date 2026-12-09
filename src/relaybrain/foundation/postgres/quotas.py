"""Deployment document storage, transcription, and external API spend quotas (ATT-B7, design §9 & §11)."""
from __future__ import annotations

import datetime
import math
import uuid

DEFAULT_ACCOUNT_DAILY_BYTES: int = 1024 * 1024 * 1024          # 1 GiB per UTC day
DEFAULT_ACCOUNT_LIFETIME_BYTES: int = 10 * 1024 * 1024 * 1024  # 10 GiB per Account (erasure reclaims)
DEFAULT_TRANSCRIPTION_MAX_MINUTES_PER_DAY: int = 240
DEFAULT_EXTERNAL_DAILY_SPEND_CAP_MICROUSD: int | None = None
ASR_DEFAULT_MICROUSD_PER_MINUTE: int = 6000
EMBEDDING_DEFAULT_MICROUSD_PER_1K_BYTES: int = 20

_GET_POLICY_SQL = (
    "SELECT account_daily_bytes, account_lifetime_bytes, default_project_bytes,"
    " transcription_max_minutes_per_day, external_daily_spend_cap_microusd"
    " FROM rb_documents.quota_policies WHERE deployment_id=%s"
)
_UPSERT_POLICY_SQL = (
    "INSERT INTO rb_documents.quota_policies("
    "deployment_id,account_daily_bytes,account_lifetime_bytes,default_project_bytes,"
    "transcription_max_minutes_per_day,external_daily_spend_cap_microusd,updated_by,updated_at"
    ") VALUES (%s,%s,%s,%s,%s,%s,%s,clock_timestamp())"
    " ON CONFLICT (deployment_id) DO UPDATE SET"
    " account_daily_bytes=EXCLUDED.account_daily_bytes,"
    " account_lifetime_bytes=EXCLUDED.account_lifetime_bytes,"
    " default_project_bytes=EXCLUDED.default_project_bytes,"
    " transcription_max_minutes_per_day=EXCLUDED.transcription_max_minutes_per_day,"
    " external_daily_spend_cap_microusd=EXCLUDED.external_daily_spend_cap_microusd,"
    " updated_by=EXCLUDED.updated_by, updated_at=clock_timestamp()"
)
_GET_PROJECT_QUOTA_SQL = (
    "SELECT max_bytes FROM rb_documents.project_quotas WHERE deployment_id=%s AND project_id=%s"
)
_UPSERT_PROJECT_QUOTA_SQL = (
    "INSERT INTO rb_documents.project_quotas(deployment_id,project_id,max_bytes,updated_by,updated_at)"
    " VALUES (%s,%s,%s,%s,clock_timestamp())"
    " ON CONFLICT (deployment_id,project_id) DO UPDATE SET"
    " max_bytes=EXCLUDED.max_bytes, updated_by=EXCLUDED.updated_by, updated_at=clock_timestamp()"
)
_DELETE_PROJECT_QUOTA_SQL = (
    "DELETE FROM rb_documents.project_quotas WHERE deployment_id=%s AND project_id=%s"
)
_ACCOUNT_LIFETIME_USED_SQL = "SELECT rb_documents.account_lifetime_used_bytes(%s,%s) AS used"
_PROJECT_USED_SQL = "SELECT rb_documents.project_used_bytes(%s,%s) AS used"
_CHECK_TRANSCRIPTION_SQL = (
    "SELECT allowed, used_seconds, limit_seconds, owner_account"
    " FROM rb_documents.check_and_record_transcription_seconds(%s,%s,%s,%s)"
)
_CHECK_SPEND_SQL = (
    "SELECT allowed, used_microusd, cap_microusd"
    " FROM rb_documents.check_and_record_external_spend(%s,%s,%s,%s)"
)


class QuotaError(ValueError):
    """Invalid quota policy or quota argument."""


def _deployment_id(value: str) -> str:
    if not isinstance(value, str):
        raise QuotaError("invalid deployment_id")
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise QuotaError("invalid deployment_id") from exc


def _pos_int(value: object, name: str, *, min_val: int = 1, max_val: int = 2**63 - 1) -> int:
    if type(value) is not int or value < min_val or value > max_val:
        raise QuotaError(f"invalid {name}")
    return value


def _nonempty(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise QuotaError(f"invalid {name}")
    return value.strip()


def default_policy() -> dict:
    return {
        "accountDailyBytes": DEFAULT_ACCOUNT_DAILY_BYTES,
        "accountLifetimeBytes": DEFAULT_ACCOUNT_LIFETIME_BYTES,
        "defaultProjectBytes": None,
        "transcriptionMaxMinutesPerDay": DEFAULT_TRANSCRIPTION_MAX_MINUTES_PER_DAY,
        "externalDailySpendCapMicrousd": DEFAULT_EXTERNAL_DAILY_SPEND_CAP_MICROUSD,
    }


def normalize_policy(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise QuotaError("quota policy must be a mapping")
    allowed = {
        "accountDailyBytes",
        "accountLifetimeBytes",
        "defaultProjectBytes",
        "transcriptionMaxMinutesPerDay",
        "externalDailySpendCapMicrousd",
    }
    extra = set(raw) - allowed
    if extra:
        raise QuotaError("unexpected quota policy keys")
    d = default_policy()
    if "accountDailyBytes" in raw and raw["accountDailyBytes"] is not None:
        d["accountDailyBytes"] = _pos_int(raw["accountDailyBytes"], "accountDailyBytes")
    if "accountLifetimeBytes" in raw and raw["accountLifetimeBytes"] is not None:
        d["accountLifetimeBytes"] = _pos_int(raw["accountLifetimeBytes"], "accountLifetimeBytes")
    if "defaultProjectBytes" in raw:
        v = raw["defaultProjectBytes"]
        d["defaultProjectBytes"] = None if v is None else _pos_int(v, "defaultProjectBytes")
    if "transcriptionMaxMinutesPerDay" in raw and raw["transcriptionMaxMinutesPerDay"] is not None:
        d["transcriptionMaxMinutesPerDay"] = _pos_int(
            raw["transcriptionMaxMinutesPerDay"], "transcriptionMaxMinutesPerDay", min_val=1, max_val=10080
        )
    if "externalDailySpendCapMicrousd" in raw:
        v = raw["externalDailySpendCapMicrousd"]
        d["externalDailySpendCapMicrousd"] = None if v is None else _pos_int(
            v, "externalDailySpendCapMicrousd", min_val=0
        )
    return d


def _row_val(row, key: str, pos: int):
    return row[key] if isinstance(row, dict) else row[pos]


def get_policy(tx, deployment_id: str) -> dict:
    dep = _deployment_id(deployment_id)
    row = tx.execute(_GET_POLICY_SQL, (dep,)).fetchone()
    if row is None:
        return default_policy()
    return {
        "accountDailyBytes": int(_row_val(row, "account_daily_bytes", 0)),
        "accountLifetimeBytes": int(_row_val(row, "account_lifetime_bytes", 1)),
        "defaultProjectBytes": (
            int(_row_val(row, "default_project_bytes", 2))
            if _row_val(row, "default_project_bytes", 2) is not None
            else None
        ),
        "transcriptionMaxMinutesPerDay": int(_row_val(row, "transcription_max_minutes_per_day", 3)),
        "externalDailySpendCapMicrousd": (
            int(_row_val(row, "external_daily_spend_cap_microusd", 4))
            if _row_val(row, "external_daily_spend_cap_microusd", 4) is not None
            else None
        ),
    }


def save_policy(tx, deployment_id: str, raw: dict, *, updated_by: str) -> dict:
    dep = _deployment_id(deployment_id)
    actor = _nonempty(updated_by, "updated_by")
    policy = normalize_policy(raw)
    tx.execute(
        _UPSERT_POLICY_SQL,
        (
            dep,
            policy["accountDailyBytes"],
            policy["accountLifetimeBytes"],
            policy["defaultProjectBytes"],
            policy["transcriptionMaxMinutesPerDay"],
            policy["externalDailySpendCapMicrousd"],
            actor,
        ),
    )
    return policy


def set_project_quota(tx, deployment_id: str, project_id: str, max_bytes: int | None, *, updated_by: str) -> int | None:
    dep = _deployment_id(deployment_id)
    prj = _nonempty(project_id, "project_id")
    actor = _nonempty(updated_by, "updated_by")
    if max_bytes is None:
        tx.execute(_DELETE_PROJECT_QUOTA_SQL, (dep, prj))
        return None
    limit = _pos_int(max_bytes, "max_bytes")
    tx.execute(_UPSERT_PROJECT_QUOTA_SQL, (dep, prj, limit, actor))
    return limit


def get_project_quota(tx, deployment_id: str, project_id: str) -> int | None:
    dep = _deployment_id(deployment_id)
    prj = _nonempty(project_id, "project_id")
    row = tx.execute(_GET_PROJECT_QUOTA_SQL, (dep, prj)).fetchone()
    if row is None:
        return None
    return int(_row_val(row, "max_bytes", 0))


def effective_project_quota(tx, deployment_id: str, project_id: str | None) -> int | None:
    if project_id is None:
        return None
    explicit = get_project_quota(tx, deployment_id, project_id)
    if explicit is not None:
        return explicit
    return get_policy(tx, deployment_id)["defaultProjectBytes"]


def account_lifetime_used_bytes(tx, deployment_id: str, account: str) -> int:
    dep = _deployment_id(deployment_id)
    acct = _nonempty(account, "account")
    row = tx.execute(_ACCOUNT_LIFETIME_USED_SQL, (dep, acct)).fetchone()
    return int(_row_val(row, "used", 0)) if row is not None else 0


def project_used_bytes(tx, deployment_id: str, project_id: str) -> int:
    dep = _deployment_id(deployment_id)
    prj = _nonempty(project_id, "project_id")
    row = tx.execute(_PROJECT_USED_SQL, (dep, prj)).fetchone()
    return int(_row_val(row, "used", 0)) if row is not None else 0


def check_storage_quotas(
    tx,
    deployment_id: str,
    account: str,
    project_id: str | None,
    add_bytes: int,
    *,
    account_daily_used_bytes: int | None = None,
    account_daily_limit: int | None = None,
    account_lifetime_limit: int | None = None,
    project_limit: int | None = None,
) -> str | None:
    """Evaluate per-Account daily/lifetime and optional per-Project quotas; return refusal reason or None."""
    if add_bytes < 0:
        raise QuotaError("invalid add_bytes")
    policy = get_policy(tx, deployment_id)
    eff_daily_limit = account_daily_limit if account_daily_limit is not None else policy["accountDailyBytes"]
    if account_daily_used_bytes is not None and account_daily_used_bytes + add_bytes > eff_daily_limit:
        return "daily_bytes"
    eff_lifetime = account_lifetime_limit if account_lifetime_limit is not None else policy["accountLifetimeBytes"]
    if account_lifetime_used_bytes(tx, deployment_id, account) + add_bytes > eff_lifetime:
        return "lifetime_quota"
    if project_id is not None:
        eff_proj = project_limit
        if eff_proj is None:
            explicit = get_project_quota(tx, deployment_id, project_id)
            eff_proj = explicit if explicit is not None else policy["defaultProjectBytes"]
        if eff_proj is not None and project_used_bytes(tx, deployment_id, project_id) + add_bytes > eff_proj:
            return "project_quota"
    return None


def check_and_record_transcription_seconds(
    tx,
    deployment_id: str,
    doc_ref: str,
    seconds: int,
    *,
    max_minutes_per_day: int | None = None,
) -> tuple[bool, int, int, str]:
    dep = _deployment_id(deployment_id)
    sec = _pos_int(seconds, "seconds", min_val=0, max_val=86400 * 31)
    lim = None if max_minutes_per_day is None else _pos_int(max_minutes_per_day, "max_minutes_per_day", min_val=0, max_val=10080)
    row = tx.execute(_CHECK_TRANSCRIPTION_SQL, (dep, doc_ref, sec, lim)).fetchone()
    return (
        bool(_row_val(row, "allowed", 0)),
        int(_row_val(row, "used_seconds", 1)),
        int(_row_val(row, "limit_seconds", 2)),
        str(_row_val(row, "owner_account", 3)),
    )


def check_and_record_external_spend(
    tx,
    deployment_id: str,
    account: str,
    microusd: int,
    *,
    cap_microusd: int | None = None,
) -> tuple[bool, int, int | None]:
    dep = _deployment_id(deployment_id)
    acct = _nonempty(account, "account")
    amt = _pos_int(microusd, "microusd", min_val=0)
    cap = None if cap_microusd is None else _pos_int(cap_microusd, "cap_microusd", min_val=0)
    row = tx.execute(_CHECK_SPEND_SQL, (dep, acct, amt, cap)).fetchone()
    raw_cap = _row_val(row, "cap_microusd", 2)
    return (
        bool(_row_val(row, "allowed", 0)),
        int(_row_val(row, "used_microusd", 1)),
        int(raw_cap) if raw_cap is not None else None,
    )


def estimate_asr_cost_microusd(duration_seconds: float, rate_microusd_per_minute: int = ASR_DEFAULT_MICROUSD_PER_MINUTE) -> int:
    if not math.isfinite(duration_seconds) or duration_seconds <= 0.0:
        return 0
    return max(1, math.ceil((duration_seconds / 60.0) * rate_microusd_per_minute))


def estimate_embedding_cost_microusd(total_bytes: int, rate_microusd_per_1k_bytes: int = EMBEDDING_DEFAULT_MICROUSD_PER_1K_BYTES) -> int:
    if total_bytes <= 0:
        return 0
    return max(1, math.ceil((total_bytes / 1000.0) * rate_microusd_per_1k_bytes))


class SpendQuotaTracker:
    """UTC-day external API spend cap tracker backed by StateFile when persistent or dict in tests."""

    def __init__(self, state_file=None) -> None:
        self.state_file = state_file
        self._memory_state: dict[str, str] = {}

    @staticmethod
    def _day_key(now: datetime.datetime | None = None) -> str:
        dt = now if now is not None else datetime.datetime.now(datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d")

    def _read_map(self) -> dict[str, str]:
        if self.state_file is None:
            return dict(self._memory_state)
        raw = self.state_file.read()
        return {k: str(v) for k, v in raw.items() if isinstance(k, str) and v is not None}

    def _write_map(self, data: dict[str, str]) -> None:
        keys = sorted(k for k in data if len(k) == 10 and k[4] == "-" and k[7] == "-")[-7:]
        trimmed = {k: data[k] for k in keys}
        if self.state_file is None:
            self._memory_state = trimmed
        else:
            self.state_file.write(trimmed)

    def used_microusd(self, *, now: datetime.datetime | None = None) -> int:
        val = self._read_map().get(self._day_key(now))
        if val is None:
            return 0
        try:
            parsed = int(val)
            return max(0, parsed)
        except ValueError:
            return 0

    def check_and_record(
        self,
        microusd: int,
        *,
        cap_microusd: int | None,
        now: datetime.datetime | None = None,
    ) -> tuple[bool, int]:
        if microusd < 0:
            raise QuotaError("invalid microusd")
        key = self._day_key(now)
        state = self._read_map()
        current = 0
        if key in state:
            try:
                current = max(0, int(state[key]))
            except ValueError:
                current = 0
        if cap_microusd is not None and current + microusd > cap_microusd:
            return (False, current)
        if cap_microusd is not None and microusd == 0 and current >= cap_microusd:
            return (False, current)
        updated = current + microusd
        state[key] = str(updated)
        self._write_map(state)
        return (True, updated)
