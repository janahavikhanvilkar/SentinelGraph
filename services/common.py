"""Shared paths, taxonomy constants, and helper functions."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "configs"
RULES_DIR = CONFIG_DIR / "rules"
SCHEMA_PATH = CONFIG_DIR / "schema_ocsf.json"
PLAYBOOKS_PATH = CONFIG_DIR / "playbooks.yaml"
DATA_DIR = PROJECT_ROOT / "data"

TACTIC_ORDER: list[str] = [
    "Initial Access",
    "Execution",
    "Privilege Escalation",
    "Lateral Movement",
    "Exfiltration",
]

TACTIC_INDEX: dict[str, int] = {t: i for i, t in enumerate(TACTIC_ORDER)}

SOURCES: list[str] = ["cloud", "endpoint", "web", "database", "idp"]

HIGH_FANOUT_PREFIXES: tuple[str, ...] = (
    "ip:10.0.0.1",
    "ip:10.0.0.2",
    "ip:10.10.0.1",
    "ip:172.16.0.1",
    "host:proxy-01.corp.local",
    "host:nat-gw-01.corp.local",
)

ASSET_CRITICALITY_MAP: dict[str, float] = {
    "host:db-prod-01.corp.local": 1.0,
    "host:analytics-01.corp.local": 0.9,
    "host:app-core-03.corp.local": 0.85,
    "host:api-gw-01.corp.local": 0.85,
    "host:dc-01.corp.local": 1.0,
    "host:web-edge-02.corp.local": 0.75,
    "host:wkst-fin-04.corp.local": 0.65,
    "resource:s3://corp-finance-vault": 1.0,
    "resource:s3://corp-customer-exports": 0.95,
    "resource:db://prod/payroll": 1.0,
    "resource:db://prod/customers": 0.95,
    "resource:iam://role/prod-admin": 1.0,
    "resource:secret://prod/api-keys": 0.95,
    "resource:rds://snapshot/prod-db-daily": 0.95,
    "resource:cloudtrail://org-audit-trail": 0.95,
}

CORPORATE_ASNS: set[str] = {"AS64500", "AS64501", "AS15169"}

INCIDENT_STATUSES: tuple[str, ...] = ("Open", "Investigating", "Contained", "Closed")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_iso_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def get_nested(obj: dict[str, Any], dotted_path: str, default: Any = None) -> Any:
    current: Any = obj
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return default
    return current


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def asset_criticality_for(entities: dict[str, str | None], fallback: float = 0.5) -> float:
    score = fallback
    for key in ("resource", "host", "user"):
        val = entities.get(key)
        if not val:
            continue
        if val in ASSET_CRITICALITY_MAP:
            score = max(score, ASSET_CRITICALITY_MAP[val])
        elif "db-prod" in val or "vault" in val or "payroll" in val or "admin" in val:
            score = max(score, 0.9)
        elif "prod" in val or "core" in val:
            score = max(score, 0.78)
    return clamp(score, 0.0, 1.0)
