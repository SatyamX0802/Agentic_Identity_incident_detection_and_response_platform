"""Deterministic incident risk assessment and source-aware disposition policy.

Lifecycle stages RISK_ASSESSMENT and POLICY_EVALUATION. Pure Python. Risk never depends on a
model's opinion of its own confidence; `needs_more_evidence` uses the evidence-based score.

Incidents come only from Microsoft Sentinel and are never resolved automatically: every disposition is analyst
review (with the approval workflow for High/Critical risk or recommended containment) or inconclusive.
"""

from __future__ import annotations

from typing import Any

from app.services.correlation import MEDIUM_CONFIDENCE, correlate

POLICY_VERSION = "incident-disposition-2026-12-07.v2"
RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
RANK_TO_RISK = {v: k for k, v in RISK_ORDER.items()}


def _gaps(evidence: list[Any]) -> list[Any]:
    return [e for e in evidence if getattr(e, "collection_status", "collected") in {"missing", "failed"}]


def assess_incident_risk(case: Any, evidence: list[Any], investigation: Any | None) -> dict[str, Any]:
    """Deterministic risk; the AI-assessed risk may escalate it but never lower it."""
    factors: list[str] = []
    score = RISK_ORDER.get(getattr(case, "severity", "Medium"), 2)
    factors.append(f"incident_severity={getattr(case, 'severity', 'Medium')}")

    gaps = _gaps(evidence)
    if gaps:
        score = max(score, 2)
        factors.append(f"collection_gaps={len(gaps)} (missing telemetry is not evidence of safety)")
    for signal in correlate(evidence):
        if signal["direction"] == "threat" and signal["strength"] == "strong":
            score = max(score, 3)
            factors.append(f"strong_signal={signal['signal']}")
    for e in evidence:
        f = getattr(e, "normalized_fields", {}) or {}
        if str(f.get("device_risk", "")).lower() == "high" or str(f.get("riskScore", "")).lower() == "high":
            score = max(score, 3)
            factors.append("device_risk=high")
        if f.get("protected_target") is True or any("admin" in str(r).lower() for r in f.get("privileged_roles") or []):
            score = max(score, 4)
            factors.append("privileged_or_protected_identity=true")

    ai_risk = getattr(investigation, "risk_level", None) if investigation else None
    verdict = getattr(investigation, "verdict", None) if investigation else None
    if investigation is not None:
        sup = list(getattr(investigation, "supporting_evidence_ids", []) or [])
        con = list(getattr(investigation, "contradicting_evidence_ids", []) or [])
        if sup and con:
            score = max(score, 2)
            factors.append("conflicting_evidence=true")
        if verdict == "Likely malicious":
            score = max(score, 3)
            factors.append("verdict=Likely malicious")
        elif verdict in {"Suspicious", "Inconclusive"}:
            score = max(score, 2)
            factors.append(f"verdict={verdict}")
    if ai_risk in RISK_ORDER and RISK_ORDER[ai_risk] > score:
        score = RISK_ORDER[ai_risk]
        factors.append(f"ai_assessed_risk_escalation={ai_risk}")
    return {"deterministic_risk": RANK_TO_RISK[score], "ai_assessed_risk": ai_risk, "factors": factors}


def evaluate_disposition(
    case: Any,
    evidence: list[Any],
    investigation: Any | None,
    risk: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the deterministic disposition decision with every check that produced it."""
    risk = risk or assess_incident_risk(case, evidence, investigation)
    source = getattr(case, "source_type", None)
    final_risk = risk["deterministic_risk"]
    verdict = getattr(investigation, "verdict", None) if investigation else None
    report = getattr(investigation, "report", None) if investigation else None
    recs = list((report or {}).get("recommendations") or [])

    if verdict == "Inconclusive":
        decision, reasons = "inconclusive", ["Investigation could not establish a conclusion."]
    else:
        decision, reasons = "analyst_review", ["Incidents are never resolved automatically; an analyst decides."]

    approval_workflow_required = final_risk in {"High", "Critical"} or bool(recs)
    confidence = getattr(investigation, "confidence", None)
    return {
        "policy_version": POLICY_VERSION,
        "decision": decision,
        "needs_more_evidence": verdict == "Inconclusive" or (confidence is not None and confidence * 100 < MEDIUM_CONFIDENCE),
        "source_type": source,
        "deterministic_risk": final_risk,
        "ai_assessed_risk": risk.get("ai_assessed_risk"),
        "risk_factors": risk.get("factors", []),
        "approval_workflow_required": approval_workflow_required,
        "reasons": reasons,
    }
