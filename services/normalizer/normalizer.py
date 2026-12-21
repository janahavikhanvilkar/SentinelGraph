"""OCSF envelope mapper, schema validator, and canonical entity resolver."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from services.common import SCHEMA_PATH, asset_criticality_for, format_iso_ts, parse_iso_ts

DOMAIN_PREFIX_RE = re.compile(r"^[a-zA-Z0-9._-]+\\")
NON_USER_RE = re.compile(r"[^a-z0-9._-]+")
NON_HOST_RE = re.compile(r"[^a-z0-9._-]+")
NON_IP_RE = re.compile(r"[^0-9a-fA-F.:]+")
DEFAULT_DOMAIN = "corp.local"


def canonicalize_user(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    # Strip Windows DOMAIN\user
    val = DOMAIN_PREFIX_RE.sub("", val)
    # Strip user@domain.tld
    if "@" in val:
        val = val.split("@", 1)[0]
    val = val.lower().strip()
    val = NON_USER_RE.sub("_", val).strip("._-")
    if not val:
        return None
    return f"user:{val}"


def canonicalize_host(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if not val:
        return None
    # If already prefixed, unwrap
    if val.startswith("host:"):
        val = val[5:]
    val = val.split(":", 1)[0]
    val = NON_HOST_RE.sub("", val).strip(".")
    if not val:
        return None
    if "." not in val:
        val = f"{val}.{DEFAULT_DOMAIN}"
    return f"host:{val}"


def canonicalize_ip(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if val.startswith("ip:"):
        val = val[3:]
    val = NON_IP_RE.sub("", val)
    if not val:
        return None
    return f"ip:{val}"


def canonicalize_process(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if not val:
        return None
    if val.startswith("process:"):
        val = val[8:]
    # Keep basename for consistent alias resolution
    val = val.replace("\\", "/").rsplit("/", 1)[-1]
    val = re.sub(r"[^a-z0-9._-]+", "", val)
    if not val:
        return None
    return f"process:{val}"


def canonicalize_resource(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if not val:
        return None
    if val.startswith("resource:"):
        val = val[9:]
    val = val.replace("resource://", "")
    val = re.sub(r"[^a-z0-9._/:@#=-]+", "_", val).strip("_")
    if not val:
        return None
    return f"resource:{val}"


def _normalize_outcome(raw: Any) -> str:
    if raw is None:
        return "unknown"
    text = str(raw).strip().lower()
    if text in {"success", "ok", "allow", "allowed", "200", "true"}:
        return "success"
    if text in {"failure", "fail", "failed", "deny", "denied", "error"}:
        return "failure"
    if text in {"blocked", "block", "drop", "quarantined"}:
        return "blocked"
    return "unknown"


@dataclass
class NormalizationResult:
    events: list[dict[str, Any]] = field(default_factory=list)
    dropped_count: int = 0
    malformed_count: int = 0
    errors: list[dict[str, str]] = field(default_factory=list)

    @property
    def total_received(self) -> int:
        return len(self.events) + self.dropped_count


class OCSFNormalizer:
    """Maps raw telemetry across 5 sources into validated OCSF envelopes."""

    def __init__(self, schema_path: Path | None = None) -> None:
        path = schema_path or SCHEMA_PATH
        with path.open("r", encoding="utf-8") as fh:
            self.schema = json.load(fh)
        self.validator = Draft202012Validator(self.schema, format_checker=FormatChecker())
        self.total_dropped = 0
        self.total_malformed = 0

    def _map_source_payload(self, raw: dict[str, Any]) -> dict[str, Any]:
        source = str(raw.get("source", "")).strip().lower()
        event_id = raw.get("event_id")
        ts_raw = raw.get("timestamp")

        if not event_id or not isinstance(event_id, str):
            raise ValueError("missing or invalid event_id")
        if not ts_raw or not isinstance(ts_raw, str):
            raise ValueError("missing or invalid timestamp")
        timestamp = format_iso_ts(parse_iso_ts(ts_raw))

        # Already normalized OCSF envelope passthrough + re-canonicalization
        if "entities" in raw and "attributes" in raw and "category" in raw:
            entities_in = raw["entities"] or {}
            entities = {
                "user": canonicalize_user(entities_in.get("user", "").replace("user:", "") if entities_in.get("user") else None),
                "host": canonicalize_host(entities_in.get("host")),
                "ip": canonicalize_ip(entities_in.get("ip")),
                "process": canonicalize_process(entities_in.get("process")),
                "resource": canonicalize_resource(entities_in.get("resource")),
            }
            attrs = dict(raw["attributes"] or {})
            attrs.setdefault("asset_criticality", asset_criticality_for(entities))
            return {
                "event_id": event_id,
                "timestamp": timestamp,
                "source": source,
                "category": raw["category"],
                "entities": entities,
                "attributes": attrs,
            }

        if source == "idp":
            raw_user = raw.get("actor_email") or raw.get("user")
            raw_host = raw.get("device") or raw.get("host")
            entities = {
                "user": canonicalize_user(raw_user),
                "host": canonicalize_host(raw_host),
                "ip": canonicalize_ip(raw.get("client_ip") or raw.get("src_ip")),
                "process": None,
                "resource": canonicalize_resource("idp://corp-sso"),
            }
            attrs = {
                "action": str(raw.get("event_type") or raw.get("action") or "sso_login"),
                "outcome": _normalize_outcome(raw.get("result") or raw.get("outcome")),
                "geo_country": str(raw.get("geo_country") or "UNKNOWN"),
                "asn": str(raw.get("asn") or "UNKNOWN"),
                "user_agent": str(raw.get("user_agent") or ""),
                "auth_method": str(raw.get("auth_method") or "sso"),
                "mfa_used": bool(raw.get("mfa_verified")) if raw.get("mfa_verified") is not None else None,
                "session_id": str(raw.get("session_id") or ""),
                "error_code": str(raw.get("error_code") or ""),
                "raw_user": str(raw_user or ""),
                "raw_host": str(raw_host or ""),
                "bytes_out": float(raw.get("bytes_out") or 0.0),
                "bytes_in": float(raw.get("bytes_in") or 0.0),
            }
            category = "authentication"

        elif source == "cloud":
            user_obj = raw.get("userIdentity")
            raw_user = user_obj.get("userName") if isinstance(user_obj, dict) else raw.get("user")
            raw_host = raw.get("host") or raw.get("hostname")
            res = raw.get("resourceArn") or raw.get("resource")
            entities = {
                "user": canonicalize_user(raw_user),
                "host": canonicalize_host(raw_host),
                "ip": canonicalize_ip(raw.get("sourceIPAddress") or raw.get("src_ip")),
                "process": None,
                "resource": canonicalize_resource(res),
            }
            cat = str(raw.get("eventCategory") or "api_activity")
            if cat not in {"iam_change", "api_activity", "data_transfer"}:
                cat = "api_activity"
            attrs = {
                "action": str(raw.get("eventName") or raw.get("action") or "api_call"),
                "outcome": _normalize_outcome(raw.get("outcome")),
                "geo_country": str(raw.get("geo_country") or "UNKNOWN"),
                "asn": str(raw.get("asn") or "UNKNOWN"),
                "user_agent": str(raw.get("userAgent") or raw.get("user_agent") or ""),
                "privilege_delta": str(raw.get("privilege_delta") or ""),
                "bytes_out": float(raw.get("bytes_out") or 0.0),
                "bytes_in": float(raw.get("bytes_in") or 0.0),
                "raw_user": str(raw_user or ""),
                "raw_host": str(raw_host or ""),
            }
            category = cat

        elif source == "endpoint":
            raw_user = raw.get("user")
            raw_host = raw.get("hostname") or raw.get("host")
            target_host = raw.get("target_host")
            action = str(raw.get("action") or "process_start")
            category = (
                "network_activity"
                if action in {"ssh_lateral", "winrm_exec", "smb_session", "rdp_pivot", "psexec", "wmi_exec", "network_connect"}
                else ("file_activity" if action == "file_access" else "process_activity")
            )
            res_raw = f"host://{canonicalize_host(target_host)[5:]}" if target_host else None
            entities = {
                "user": canonicalize_user(raw_user),
                "host": canonicalize_host(raw_host),
                "ip": canonicalize_ip(raw.get("src_ip") or raw.get("client_ip")),
                "process": canonicalize_process(raw.get("process_name") or raw.get("process")),
                "resource": canonicalize_resource(res_raw) if res_raw else None,
            }
            attrs = {
                "action": action,
                "outcome": _normalize_outcome(raw.get("outcome")),
                "command_line": str(raw.get("command_line") or ""),
                "parent_process": str(raw.get("parent_process") or ""),
                "target_host": canonicalize_host(target_host) or "" if target_host else "",
                "dst_ip": str(raw.get("dst_ip") or ""),
                "dst_port": int(raw["dst_port"]) if raw.get("dst_port") is not None else None,
                "privilege_delta": str(raw.get("privilege_delta") or ""),
                "geo_country": str(raw.get("geo_country") or "UNKNOWN"),
                "asn": str(raw.get("asn") or "UNKNOWN"),
                "bytes_out": float(raw.get("bytes_out") or 0.0),
                "bytes_in": float(raw.get("bytes_in") or 0.0),
                "raw_user": str(raw_user or ""),
                "raw_host": str(raw_host or ""),
            }

        elif source == "web":
            raw_user = raw.get("username") or raw.get("user")
            raw_host = raw.get("server_host") or raw.get("host")
            uri = str(raw.get("uri") or "/")
            entities = {
                "user": canonicalize_user(raw_user),
                "host": canonicalize_host(raw_host),
                "ip": canonicalize_ip(raw.get("remote_addr") or raw.get("src_ip")),
                "process": None,
                "resource": canonicalize_resource(f"http://{uri.split('?', 1)[0]}"),
            }
            status_code = int(raw["status"]) if raw.get("status") is not None else None
            attrs = {
                "action": str(raw.get("action") or "http_request"),
                "outcome": _normalize_outcome(raw.get("outcome")),
                "http_method": str(raw.get("method") or "GET"),
                "http_path": uri,
                "waf_rule": str(raw.get("waf_rule") or ""),
                "status_code": status_code,
                "bytes_out": float(raw.get("bytes_sent") or raw.get("bytes_out") or 0.0),
                "bytes_in": float(raw.get("bytes_received") or raw.get("bytes_in") or 0.0),
                "user_agent": str(raw.get("user_agent") or ""),
                "geo_country": str(raw.get("geo_country") or "UNKNOWN"),
                "asn": str(raw.get("asn") or "UNKNOWN"),
                "raw_user": str(raw_user or ""),
                "raw_host": str(raw_host or ""),
            }
            category = "http_request"

        elif source == "database":
            raw_user = raw.get("db_user") or raw.get("user")
            raw_host = raw.get("db_host") or raw.get("host")
            entities = {
                "user": canonicalize_user(raw_user),
                "host": canonicalize_host(raw_host),
                "ip": canonicalize_ip(raw.get("client_ip") or raw.get("src_ip")),
                "process": None,
                "resource": canonicalize_resource(raw.get("database_resource") or "db://prod/default"),
            }
            attrs = {
                "action": str(raw.get("action") or "sql_query"),
                "outcome": _normalize_outcome(raw.get("outcome")),
                "query_fingerprint": str(raw.get("query") or "").lower(),
                "rows_returned": int(raw["rows_returned"]) if raw.get("rows_returned") is not None else None,
                "bytes_out": float(raw.get("bytes_out") or 0.0),
                "bytes_in": float(raw.get("bytes_in") or 0.0),
                "geo_country": str(raw.get("geo_country") or "UNKNOWN"),
                "asn": str(raw.get("asn") or "UNKNOWN"),
                "raw_user": str(raw_user or ""),
                "raw_host": str(raw_host or ""),
            }
            category = "database_query"

        else:
            raise ValueError(f"unsupported source: {source!r}")

        attrs["asset_criticality"] = asset_criticality_for(entities)
        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "source": source,
            "category": category,
            "entities": entities,
            "attributes": attrs,
        }

    def normalize_event(self, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("event payload must be a JSON object")
        envelope = self._map_source_payload(raw)
        errors = list(self.validator.iter_errors(envelope))
        if errors:
            raise ValueError(f"OCSF validation failed: {errors[0].message}")
        return envelope

    def normalize_batch(self, raw_events: list[dict[str, Any]]) -> NormalizationResult:
        result = NormalizationResult()
        for idx, raw in enumerate(raw_events):
            try:
                envelope = self.normalize_event(raw)
                result.events.append(envelope)
            except Exception as exc:
                result.dropped_count += 1
                result.malformed_count += 1
                self.total_dropped += 1
                self.total_malformed += 1
                if len(result.errors) < 50:
                    result.errors.append({
                        "index": str(idx),
                        "event_id": str(raw.get("event_id", "")) if isinstance(raw, dict) else "",
                        "reason": str(exc),
                    })
        return result
