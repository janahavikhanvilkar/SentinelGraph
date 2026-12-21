"""YAML/Sigma-style deterministic rule evaluation engine."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from services.common import RULES_DIR, clamp, get_nested, parse_iso_ts
from services.detector.models import AlertCandidate, score_to_severity


class RuleEngine:
    """Evaluates deterministic YAML rules against normalized OCSF events."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or RULES_DIR
        self.rules: list[dict[str, Any]] = []
        self._load_rules()
        # Stateful tracking for cross-event rules
        self._geo_history: dict[str, deque[tuple[Any, str, str, str]]] = defaultdict(deque)
        self._fail_history: dict[str, deque[tuple[Any, str, str]]] = defaultdict(deque)
        self._ip_spray_history: dict[str, deque[tuple[Any, str, str]]] = defaultdict(deque)

    def _load_rules(self) -> None:
        self.rules.clear()
        for path in sorted(self.rules_dir.glob("*.yaml")):
            with path.open("r", encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
            for rule in doc.get("rules", []):
                self.rules.append(rule)

    def reset_state(self) -> None:
        self._geo_history.clear()
        self._fail_history.clear()
        self._ip_spray_history.clear()

    def _matches_conditions(self, event: dict[str, Any], conditions: dict[str, Any]) -> bool:
        for field_path, expected in (conditions.get("equals") or {}).items():
            actual = get_nested(event, field_path)
            if isinstance(expected, bool):
                if actual is not expected:
                    return False
            elif str(actual or "").lower() != str(expected).lower():
                return False

        for field_path, allowed in (conditions.get("in") or {}).items():
            actual = get_nested(event, field_path)
            if actual not in allowed and str(actual or "").lower() not in {str(x).lower() for x in allowed}:
                return False

        for field_path, disallowed in (conditions.get("not_in") or {}).items():
            actual = str(get_nested(event, field_path) or "")
            if actual in disallowed or actual.upper() in {str(x).upper() for x in disallowed}:
                return False

        contains_any = conditions.get("contains_any") or {}
        if contains_any:
            matched_any = False
            for field_path, needles in contains_any.items():
                actual = str(get_nested(event, field_path) or "").lower()
                if not actual:
                    continue
                if any(str(n).lower() in actual for n in needles):
                    matched_any = True
                    break
            if not matched_any:
                return False

        return True

    def _make_alert(
        self,
        rule: dict[str, Any],
        event: dict[str, Any],
        evidence_refs: list[str],
        explanation: str,
        score_override: float | None = None,
        attributions: list[dict[str, Any]] | None = None,
    ) -> AlertCandidate:
        score = clamp(score_override if score_override is not None else float(rule.get("score", 0.75)))
        ev_id = event["event_id"]
        rule_id = rule["id"]
        return AlertCandidate(
            alert_id=f"alt-rule-{rule_id.lower()}-{ev_id}",
            timestamp=event["timestamp"],
            score=round(score, 4),
            detector_type="rule",
            mitre_tactic=rule["mitre_tactic"],
            mitre_technique=rule.get("mitre_technique"),
            reason_codes=list(rule.get("reason_codes", [rule_id.lower()])),
            explanation=explanation,
            evidence_refs=list(dict.fromkeys(evidence_refs)),
            entities=dict(event["entities"]),
            source=event["source"],
            title=rule["title"],
            severity=rule.get("severity") or score_to_severity(score),
            rule_id=rule_id,
            feature_attributions=attributions or [],
        )

    def evaluate(self, events: list[dict[str, Any]]) -> list[AlertCandidate]:
        ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
        alerts: list[AlertCandidate] = []

        for event in ordered:
            ts = parse_iso_ts(event["timestamp"])
            attrs = event.get("attributes") or {}
            entities = event.get("entities") or {}
            user = entities.get("user")
            ip = entities.get("ip")

            for rule in self.rules:
                if rule.get("source") and rule["source"] != event["source"]:
                    continue
                if rule.get("category") and rule["category"] != event["category"]:
                    continue

                rtype = rule.get("type", "field_match")

                if rtype == "field_match":
                    if self._matches_conditions(event, rule.get("conditions") or {}):
                        action = attrs.get("action") or event["category"]
                        detail = (
                            attrs.get("command_line")
                            or attrs.get("http_path")
                            or attrs.get("query_fingerprint")
                            or attrs.get("privilege_delta")
                            or attrs.get("user_agent")
                            or action
                        )
                        explanation = (
                            f"Rule {rule['id']} ({rule['title']}) matched {event['source']} event "
                            f"{event['event_id']} for {user or ip or entities.get('host')}: {detail}."
                        )
                        alerts.append(
                            self._make_alert(
                                rule,
                                event,
                                [event["event_id"]],
                                explanation,
                                attributions=[
                                    {"feature": "rule_match", "value": rule["id"], "baseline": "no_match", "delta": detail}
                                ],
                            )
                        )

                elif rtype == "numeric_threshold":
                    params = rule.get("params") or {}
                    field_path = params.get("field", "attributes.bytes_out")
                    min_val = float(params.get("min_value", 1))
                    actual = get_nested(event, field_path)
                    if actual is not None and float(actual) >= min_val:
                        ratio = float(actual) / max(min_val, 1.0)
                        boosted = min(0.97, float(rule.get("score", 0.8)) + min(0.08, (ratio - 1.0) * 0.02))
                        metric_name = field_path.split(".")[-1]
                        explanation = (
                            f"Rule {rule['id']} ({rule['title']}): {metric_name}={int(float(actual)):,} "
                            f"exceeds threshold {int(min_val):,} on {event['event_id']} ({entities.get('resource') or entities.get('host')})."
                        )
                        alerts.append(
                            self._make_alert(
                                rule,
                                event,
                                [event["event_id"]],
                                explanation,
                                score_override=boosted,
                                attributions=[
                                    {
                                        "feature": metric_name,
                                        "value": float(actual),
                                        "baseline": min_val,
                                        "delta": f"{ratio:.1f}x threshold",
                                    }
                                ],
                            )
                        )

                elif rtype == "impossible_travel":
                    if not user:
                        continue
                    params = rule.get("params") or {}
                    window = timedelta(minutes=int(params.get("max_window_minutes", 60)))
                    outcome = attrs.get("outcome")
                    country = str(attrs.get("geo_country") or "UNKNOWN").upper()
                    if params.get("require_success", True) and outcome != "success":
                        continue
                    if country == "UNKNOWN":
                        continue

                    hist = self._geo_history[user]
                    while hist and (ts - hist[0][0]) > window:
                        hist.popleft()

                    prior = next((h for h in reversed(hist) if h[1] != country), None)
                    if prior:
                        prev_ts, prev_country, prev_ev_id, prev_ip = prior
                        delta_min = max(1.0, (ts - prev_ts).total_seconds() / 60.0)
                        explanation = (
                            f"Authenticated session for {user} from {country} ({ip}) occurred {delta_min:.0f} min "
                            f"after a successful login from {prev_country} ({prev_ip}) [{prev_ev_id} → {event['event_id']}]."
                        )
                        alerts.append(
                            self._make_alert(
                                rule,
                                event,
                                [prev_ev_id, event["event_id"]],
                                explanation,
                                attributions=[
                                    {
                                        "feature": "geo_transition",
                                        "value": f"{prev_country}->{country}",
                                        "baseline": "same_country",
                                        "delta": f"{delta_min:.0f}m apart",
                                    }
                                ],
                            )
                        )
                        # Keep only the baseline anchor (don't append an anomalous jump as a new home geo
                        # that would repeatedly fire bounce-back alerts on subsequent legitimate logins).
                        continue
                    hist.append((ts, country, event["event_id"], str(ip or "")))

                elif rtype == "threshold_sequence":
                    if not user:
                        continue
                    params = rule.get("params") or {}
                    window = timedelta(minutes=int(params.get("window_minutes", 30)))
                    min_fails = int(params.get("min_failures", 4))
                    outcome = attrs.get("outcome")
                    hist = self._fail_history[user]
                    while hist and (ts - hist[0][0]) > window:
                        hist.popleft()

                    if outcome == params.get("failure_outcome", "failure"):
                        hist.append((ts, event["event_id"], str(ip or "")))
                    elif outcome == "success" and len(hist) >= min_fails:
                        ev_refs = [item[1] for item in list(hist)[-min_fails:]] + [event["event_id"]]
                        fail_count = len(hist)
                        explanation = (
                            f"{fail_count} failed sign-ins for {user} within {int(window.total_seconds() // 60)} min "
                            f"followed by successful login {event['event_id']} from {ip}."
                        )
                        alerts.append(
                            self._make_alert(
                                rule,
                                event,
                                ev_refs,
                                explanation,
                                attributions=[
                                    {
                                        "feature": "auth_failure_burst",
                                        "value": fail_count,
                                        "baseline": min_fails - 1,
                                        "delta": f"+{fail_count - (min_fails - 1)} failures before success",
                                    }
                                ],
                            )
                        )
                        hist.clear()

                elif rtype == "distinct_entity_threshold":
                    params = rule.get("params") or {}
                    if attrs.get("outcome") != params.get("outcome", "failure"):
                        continue
                    group_key = entities.get(params.get("group_by", "ip"))
                    distinct_val = entities.get(params.get("distinct_field", "user"))
                    if not group_key or not distinct_val:
                        continue
                    window = timedelta(minutes=int(params.get("window_minutes", 45)))
                    min_distinct = int(params.get("min_distinct", 3))
                    hist = self._ip_spray_history[group_key]
                    while hist and (ts - hist[0][0]) > window:
                        hist.popleft()
                    hist.append((ts, distinct_val, event["event_id"]))
                    unique_targets = {item[1] for item in hist}
                    if len(unique_targets) >= min_distinct:
                        ev_refs = [item[2] for item in list(hist)[-min_distinct:]]
                        explanation = (
                            f"Source {group_key} triggered authentication failures against {len(unique_targets)} "
                            f"distinct accounts ({', '.join(sorted(unique_targets)[:4])}) inside {int(window.total_seconds() // 60)} min."
                        )
                        alerts.append(
                            self._make_alert(
                                rule,
                                event,
                                ev_refs,
                                explanation,
                                attributions=[
                                    {
                                        "feature": "distinct_target_users",
                                        "value": len(unique_targets),
                                        "baseline": min_distinct - 1,
                                        "delta": "multi-account spray",
                                    }
                                ],
                            )
                        )
                        hist.clear()

        return alerts
