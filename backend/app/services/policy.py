"""Deterministic Risk Classification & Fail-Closed Policy Decision Engine (Stages 11–12).

Pure ordinary Python code — sole authorization authority for remediation eligibility.
Incident risk (how bad is this?) and action risk (how much could this response break?) are separate: a serious
incident can still get an automatic low-impact response. Each action gets a lane: deny, auto_execute, human_approval.
AI assessments NEVER override deterministic risk or policy rules.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.config import AppConfig
from app.repositories.memory import CaseRecord, EvidenceRecord, InMemoryStore, InvestigationRecord
from app.services.action_catalog import ACTION_CATALOG, CatalogActionSpec
from app.services.correlation import HIGH_CONFIDENCE, correlate
from app.services.response_planner import resolve_parameters

POLICY_VERSION = "2026-12-07.v2"
RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

DEFAULT_PROTECTED_PATTERNS = (
    "adm.",
    "admin@",
    "breakglass",
    "break-glass",
    "emergency",
    "ceo@",
    "cfo@",
    "ciso@",
    "svc-prod",
    "global administrator",
)


@dataclass
class PolicySettings:
    protected_targets: list[str] = field(default_factory=list)  # set by an administrator (PATCH /policy/config)
    hourly_action_cap: int = 10
    per_target_hourly_cap: int = 3
    kill_switch: bool = False
    circuit_breaker_open: bool = False
    circuit_breaker_reason: str | None = None


def compute_action_fingerprint(
    *,
    case_id: str,
    action_id: str,
    target_id: str,
    parameters: dict[str, Any],
    risk: str,
    policy_version: str = POLICY_VERSION,
) -> str:
    """Compute deterministic SHA-256 fingerprint binding approval to exact execution request."""
    canonical = json.dumps(
        {
            "case_id": case_id,
            "action_id": action_id,
            "target_id": target_id.strip(),
            "parameters": parameters,
            "risk": risk,
            "policy_version": policy_version,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def is_protected_target(target_id: str, settings: PolicySettings, evidence: list[EvidenceRecord]) -> bool:
    """Deterministically check whether a target is protected (never relies solely on AI)."""
    low = target_id.strip().lower()
    if any(low == p.strip().lower() for p in settings.protected_targets):
        return True
    if any(pat in low for pat in DEFAULT_PROTECTED_PATTERNS):
        return True
    for ev in evidence:
        if ev.normalized_fields.get("protected_target") is True:
            return True
        roles = ev.normalized_fields.get("privileged_roles") or []
        if any("admin" in str(r).lower() for r in roles):
            return True
    return False


def classify_deterministic_risk(
    *,
    case: CaseRecord,
    evidence: list[EvidenceRecord],
    investigation: InvestigationRecord | None,
    target_id: str,
    settings: PolicySettings,
) -> dict[str, Any]:
    """Classify risk using deterministic factors separately from AI-assessed risk."""
    factors: list[str] = []
    escalation_reasons: list[str] = []
    missing_evidence = [
        f"{e.source_provider}:{e.source_type}"
        for e in evidence
        if e.collection_status in {"missing", "failed"}
    ]
    has_contradictions = bool(
        investigation and investigation.contradicting_evidence_ids
    )
    protected = is_protected_target(target_id, settings, evidence)

    score = RISK_ORDER.get(case.severity, 2)
    factors.append(f"case_severity={case.severity}")

    if protected:
        score = max(score, RISK_ORDER["Critical"])
        factors.append("protected_target=true")
        escalation_reasons.append("Target matches deterministic protected-target rules.")

    if any(e.normalized_fields.get("device_risk") == "high" for e in evidence):
        score = max(score, RISK_ORDER["High"])
        factors.append("device_risk=high")

    if any(s["direction"] == "threat" and s["strength"] == "strong" for s in correlate(evidence)):
        score = max(score, RISK_ORDER["High"])
        factors.append("strong_threat_signal=true")

    if missing_evidence:
        score = max(score, RISK_ORDER["Medium"])
        factors.append(f"missing_evidence_count={len(missing_evidence)}")
        escalation_reasons.append("Missing telemetry cannot be interpreted as safe.")

    if has_contradictions:
        score = max(score, RISK_ORDER["Medium"])
        factors.append("contradicting_evidence=true")
        escalation_reasons.append("Contradicting evidence requires human judgment.")

    ai_risk = investigation.risk_level if investigation else None
    if ai_risk and RISK_ORDER.get(ai_risk, 0) > score:
        # AI may escalate awareness, never downgrade deterministic risk
        score = RISK_ORDER[ai_risk]
        factors.append(f"ai_risk_escalated={ai_risk}")

    rank_to_label = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
    final_risk = rank_to_label[score]

    return {
        "ai_assessed_risk": ai_risk,
        "deterministic_factors": factors,
        "final_policy_risk": final_risk,
        "protected_target": protected,
        "escalation_reasons": escalation_reasons,
        "missing_evidence": missing_evidence,
    }


def automatic_lane_checks(
    *,
    case: CaseRecord,
    spec: CatalogActionSpec,
    target_id: str,
    parameters: dict[str, Any],
    evidence: list[EvidenceRecord],
    investigation: InvestigationRecord | None,
    protected: bool,
) -> dict[str, bool]:
    """Every condition that must hold before an action may run without a person."""
    target = target_id.strip().lower()
    recommended = ((investigation.report or {}).get("recommendations") or []) if investigation else []
    return {
        "action_is_preapproved_low_impact": spec.risk_tier == "Low" and not spec.requires_human_approval,
        "source_is_verified": case.source_type == "sentinel",
        "target_is_not_protected": not protected,
        "target_roles_are_known": any(
            e.collection_status == "collected" and isinstance(e.normalized_fields.get("privileged_roles"), list)
            and target in {str(e.normalized_fields.get(k)).lower() for k in ("userPrincipalName", "user")}
            for e in evidence
        ),
        "verdict_is_likely_malicious": bool(investigation and investigation.verdict == "Likely malicious"),
        "confidence_is_high": bool(investigation and (investigation.confidence or 0) * 100 >= HIGH_CONFIDENCE),
        "proposed_by_this_investigation": any(
            (r["action_id"], r["target_id"].lower(), r["parameters"]) == (spec.action_id, target, parameters) for r in recommended
        ),
    }


def _open_circuit_if_over_limit(store: InMemoryStore, target_id: str) -> None:
    settings = store.policy_settings
    since = datetime.now(UTC) - timedelta(hours=1)
    recent = [ex for ex in store.executions.list_all() if ex.created_at >= since]
    on_target = [ex for ex in recent if ex.target_id.lower() == target_id.strip().lower()]
    if len(recent) >= settings.hourly_action_cap:
        settings.circuit_breaker_open = True
        settings.circuit_breaker_reason = f"Hourly action cap ({settings.hourly_action_cap}) reached."
    elif len(on_target) >= settings.per_target_hourly_cap:
        settings.circuit_breaker_open = True
        settings.circuit_breaker_reason = f"Per-target hourly cap ({settings.per_target_hourly_cap}) reached for '{target_id}'."


def evaluate_policy(
    store: InMemoryStore,
    config: AppConfig,
    *,
    case: CaseRecord,
    action_id: str,
    target_id: str,
    parameters: dict[str, Any],
    evidence: list[EvidenceRecord],
    investigation: InvestigationRecord | None,
) -> dict[str, Any]:
    """Fail-closed gate for one action."""
    settings: PolicySettings = store.policy_settings
    result: dict[str, Any] = {
        "policy_version": POLICY_VERSION,
        "lane": "deny",
        "eligible_for_execution": False,
        "requires_human_approval": True,
        "risk_assessment": None,
        "action_risk": None,
        "action_fingerprint": None,
        "automatic_checks": {},
    }

    def decide(decision: str, *reasons: str, **changes: Any) -> dict[str, Any]:
        return result | {"decision": decision, "reasons": list(reasons)} | changes

    spec = ACTION_CATALOG.get(action_id)
    if spec is None:
        return decide("denied", f"Action '{action_id}' is not in the approved catalog (fail closed).")

    risk = classify_deterministic_risk(
        case=case, evidence=evidence, investigation=investigation, target_id=target_id, settings=settings
    )
    protected = risk["protected_target"]
    result |= {
        "risk_assessment": risk,
        "action_risk": "Critical" if protected else spec.risk_tier,
        "action_fingerprint": compute_action_fingerprint(
            case_id=case.case_id, action_id=action_id, target_id=target_id, parameters=parameters, risk=risk["final_policy_risk"]
        ),
    }

    if settings.kill_switch:
        return decide("denied_kill_switch", "The kill switch is on. No response action can run.")
    _open_circuit_if_over_limit(store, target_id)
    if settings.circuit_breaker_open:
        return decide("denied_circuit_breaker", settings.circuit_breaker_reason or "Circuit breaker is open (fail closed).")
    # A request may not name one target and carry another target's identifier.
    expected, problem = resolve_parameters(action_id, target_id, evidence)
    if {**parameters, "isolation_type": None} != {**expected, "isolation_type": None}:
        return decide("denied", problem or "Parameters do not match the evidence for this target.")
    missing = [p for p in spec.required_params if not str(parameters.get(p, "")).strip()]
    if missing:
        return decide("denied", f"Required parameters could not be confirmed from evidence: {', '.join(missing)}.")

    checks = automatic_lane_checks(case=case, spec=spec, target_id=target_id, parameters=parameters, evidence=evidence,
                                   investigation=investigation, protected=protected)
    automatic = all(checks.values())
    result |= {
        "automatic_checks": checks,
        "lane": "auto_execute" if automatic else "human_approval",
        "requires_human_approval": not automatic,
    }

    if automatic:
        return decide("auto_execute", "Pre-approved low-impact action; every automatic condition holds.", eligible_for_execution=True)
    failed = ", ".join(name.replace("_", " ") for name, ok in checks.items() if not ok)
    return decide("human_approval_required", f"A person must approve. Not met: {failed}.", eligible_for_execution=True)
