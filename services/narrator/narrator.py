"""Evidence-constrained narrator with deterministic event_id citation verifier."""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

from services.common import TACTIC_INDEX

CITATION_RE = re.compile(r"\[([a-zA-Z0-9._:-]+)\]")


def _split_sentences(text: str) -> list[str]:
    parts = [p.strip() for p in re.split(r"(?<=[.!?])\s+", text.strip()) if p.strip()]
    return parts


def verify_grounded_summary(summary_text: str, valid_event_ids: set[str]) -> dict[str, Any]:
    """Deterministically reject/strip any sentence lacking a valid event_id citation."""
    kept: list[str] = []
    rejected: list[dict[str, str]] = []
    cited_valid: list[str] = []

    for sentence in _split_sentences(summary_text):
        found_ids = CITATION_RE.findall(sentence)
        if not found_ids:
            rejected.append({"sentence": sentence, "reason": "missing_event_id_citation"})
            continue
        invalid = [eid for eid in found_ids if eid not in valid_event_ids]
        if invalid:
            rejected.append({
                "sentence": sentence,
                "reason": f"invalid_event_ids:{','.join(invalid)}",
            })
            continue
        kept.append(sentence)
        cited_valid.extend(found_ids)

    return {
        "verified_summary": " ".join(kept),
        "verified": len(rejected) == 0 and len(kept) > 0,
        "kept_claim_count": len(kept),
        "rejected_claim_count": len(rejected),
        "rejected_claims": rejected,
        "valid_event_ids_cited": list(dict.fromkeys(cited_valid)),
    }


class GroundedNarrator:
    """Produces concise analyst summaries grounded strictly in incident subgraph JSON."""

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("LLM_API_KEY", "").strip()
        self.model = model or os.getenv("LLM_MODEL", "gpt-4o-mini")
        self.base_url = (base_url or os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")

    def _serialize_incident_context(self, incident: dict[str, Any]) -> dict[str, Any]:
        alerts_compact = []
        for a in incident.get("alerts", [])[:25]:
            alerts_compact.append({
                "timestamp": a["timestamp"],
                "source": a["source"],
                "tactic": a["mitre_tactic"],
                "title": a["title"],
                "score": a["score"],
                "explanation": a["explanation"],
                "evidence_refs": a["evidence_refs"],
            })
        return {
            "incident_id": incident["incident_id"],
            "title": incident["title"],
            "risk_score": incident["risk_score"],
            "first_seen": incident["first_seen"],
            "last_seen": incident["last_seen"],
            "tactics": incident["tactics"],
            "primary_entities": incident["primary_entities"],
            "node_ids": [n["id"] for n in incident.get("nodes", [])],
            "edges": [
                {
                    "source": e["source"],
                    "relation": e["relation"],
                    "target": e["target"],
                    "timestamp": e["timestamp"],
                    "event_id": e["event_id"],
                }
                for e in incident.get("edges", [])[:30]
            ],
            "alerts": alerts_compact,
        }

    def _deterministic_template(self, incident: dict[str, Any]) -> str:
        alerts = sorted(incident.get("alerts", []), key=lambda a: (a["timestamp"], a["alert_id"]))
        if not alerts:
            return ""

        primary = incident.get("primary_entities") or {}
        user = primary.get("user") or "unknown user"
        host = primary.get("host") or "unknown host"
        tactics = sorted(set(incident.get("tactics", [])), key=lambda t: TACTIC_INDEX.get(t, 99))

        sentences: list[str] = []
        # Lead sentence citing the anchor alert
        first = alerts[0]
        first_ev = first["evidence_refs"][-1] if first.get("evidence_refs") else ""
        sentences.append(
            f"Incident {incident['incident_id']} tracks correlated activity involving {user} and {host} "
            f"across {len(tactics)} kill-chain stage(s) ({' -> '.join(tactics)}) beginning at {first['timestamp']} [{first_ev}]."
        )

        # One concise grounded claim per ATT&CK tactic using the highest-scoring alert in that tactic
        by_tactic: dict[str, dict[str, Any]] = {}
        for a in alerts:
            tac = a["mitre_tactic"]
            if tac not in by_tactic or a["score"] > by_tactic[tac]["score"]:
                by_tactic[tac] = a

        for tac in tactics:
            top = by_tactic.get(tac)
            if not top or not top.get("evidence_refs"):
                continue
            eid = top["evidence_refs"][-1]
            cites = " ".join(f"[{ref}]" for ref in top["evidence_refs"][:2])
            ents = top.get("entities") or {}
            target = ents.get("resource") or ents.get("host") or ents.get("ip") or host
            sentences.append(
                f"{tac}: {top['title']} observed via {top['source']} telemetry on {target} "
                f"at {top['timestamp']} (score {top['score']:.2f}) {cites}."
            )

        # Closing blast-radius / resource summary grounded on latest evidence
        last = alerts[-1]
        last_ev = last["evidence_refs"][-1] if last.get("evidence_refs") else first_ev
        res_nodes = [n["id"] for n in incident.get("nodes", []) if n["type"] == "resource"]
        res_str = ", ".join(res_nodes[:3]) if res_nodes else host
        sentences.append(
            f"Composite risk reached {incident['risk_score']:.1f}/100 across {len(incident.get('sources', []))} "
            f"source(s) impacting {res_str} through {last['timestamp']} [{last_ev}]."
        )
        return " ".join(sentences)

    def _call_llm(self, context: dict[str, Any]) -> str | None:
        if not self.api_key:
            return None
        prompt = (
            "Write a concise 4-6 sentence SOC analyst incident summary using ONLY the JSON graph below. "
            "Every single sentence MUST cite one or more exact event_id values in square brackets like [evt-c1-002]. "
            "Do not invent facts, IPs, timestamps, or event IDs.\n\n"
            + json.dumps(context)
        )
        try:
            resp = httpx.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "temperature": 0.0,
                    "messages": [
                        {"role": "system", "content": "You are an evidence-constrained SOC analyst narrator."},
                        {"role": "user", "content": prompt},
                    ],
                },
                timeout=12.0,
            )
            resp.raise_for_status()
            data = resp.json()
            return str(data["choices"][0]["message"]["content"]).strip()
        except Exception:
            return None

    def narrate(self, incident: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        valid_ids = set(incident.get("event_ids", []))
        for alert in incident.get("alerts", []):
            valid_ids.update(alert.get("evidence_refs", []))
        for edge in incident.get("edges", []):
            if edge.get("event_id"):
                valid_ids.add(edge["event_id"])

        mode = "deterministic_template"
        draft: str | None = None
        if self.api_key:
            context = self._serialize_incident_context(incident)
            llm_out = self._call_llm(context)
            if llm_out:
                draft = llm_out
                mode = "llm"

        if not draft:
            draft = self._deterministic_template(incident)
            mode = "deterministic_template"

        verification = verify_grounded_summary(draft, valid_ids)
        # Fallback if LLM output had all claims stripped by verifier
        if not verification["verified_summary"] and mode == "llm":
            draft = self._deterministic_template(incident)
            mode = "deterministic_template_fallback"
            verification = verify_grounded_summary(draft, valid_ids)

        meta = {
            "mode": mode,
            "verified": verification["verified"],
            "kept_claim_count": verification["kept_claim_count"],
            "rejected_claim_count": verification["rejected_claim_count"],
            "rejected_claims": verification["rejected_claims"],
            "valid_event_ids_cited": verification["valid_event_ids_cited"],
            "total_valid_event_ids": len(valid_ids),
        }
        return verification["verified_summary"], meta
