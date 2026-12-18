"""Pydantic schemas for the two agents: the investigation report and the response plan.

Each model is passed to Vertex AI as `response_schema` (structured output) and used to validate the
response. Application-owned facts (original incident details, initial severity, timestamps, model
information) are NOT asked from the model; they are attached by the investigator, so the model cannot
misstate them.

Status markers required by the specification are encoded in `FindingStatus`.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["Likely malicious", "Suspicious", "Inconclusive", "Likely benign"]
Severity = Literal["Low", "Medium", "High", "Critical"]
FindingStatus = Literal[
    "SUPPORTED",
    "NOT AVAILABLE",
    "INTEGRATION NOT CONFIGURED",
    "INSUFFICIENT EVIDENCE",
    "INCONCLUSIVE",
]
CatalogActionId = Literal[
    "revoke_signin_sessions",
    "mark_user_compromised",
    "isolate_device",
    "disable_gcp_sa_key",
    "disable_entra_user",
    "revoke_oauth_grants",
    "rotate_app_secret",
    "disable_service_principal",
    "block_ip_indicator",
]
IocType = Literal["ip", "account", "device", "domain", "url", "file_hash", "user_agent", "other"]
Priority = Literal["immediate", "high", "medium", "low"]
Likelihood = Literal["low", "medium", "high", "undetermined"]


class Finding(BaseModel):
    statement: str = Field(description="One factual finding. No speculation presented as fact.")
    status: FindingStatus = Field(
        description="SUPPORTED only when evidence_ids back it; otherwise the matching status marker."
    )
    evidence_ids: list[str] = Field(description="evidence_id values from the package that support the statement.")


class EntityFinding(BaseModel):
    value: str = Field(description="Entity token exactly as it appears in the evidence package (e.g. USER_001).")
    role: str = Field(description="Role of the entity in the incident.")
    evidence_ids: list[str]


class EvidenceCitation(BaseModel):
    evidence_id: str
    explanation: str


class TimelineEntry(BaseModel):
    timestamp: str = Field(description="Copy the event_timestamp of a cited evidence record exactly.")
    event: str
    evidence_ids: list[str]


class BlastRadius(BaseModel):
    summary: str
    potentially_affected: list[str] = Field(description="Entity tokens from the package only.")
    evidence_ids: list[str]


class IndicatorOfCompromise(BaseModel):
    type: IocType
    value: str = Field(description="Value or token exactly as it appears in the evidence package.")
    evidence_ids: list[str]


class FalsePositiveAssessment(BaseModel):
    likelihood: Likelihood
    rationale: str
    evidence_ids: list[str]


class RiskAssessment(BaseModel):
    level: Severity
    rationale: str
    evidence_ids: list[str]


class Recommendation(BaseModel):
    action: str
    rationale: str
    priority: Priority
    evidence_ids: list[str]


class ContainmentRecommendation(BaseModel):
    catalog_action_id: CatalogActionId
    target: str = Field(description="Entity token from the package that the action would apply to.")
    rationale: str
    evidence_ids: list[str]


# Follow-up checks the investigation agent may ask for; code runs them on the case's own entities (services/follow_up.py).
FollowUpCheck = Literal["risk_history_90d", "user_changes_30d", "signin_failures_30d", "azure_activity_from_ip"]


class Hypothesis(BaseModel):
    statement: str = Field(description="One possible explanation of the incident.")
    explanation_type: Literal["malicious", "benign"]
    status: Literal["supported", "refuted", "unresolved"]
    supporting_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]
    checks_needed: list[FollowUpCheck] = Field(
        description="Follow-up checks that would resolve an unresolved hypothesis; empty when none would help.")


class InvestigationReportLLM(BaseModel):
    """Output of the investigation agent. Incident details, timestamps and confidence are application-owned."""

    verdict: Verdict
    assessed_severity: Severity
    incident_classification: str
    executive_summary: str
    affected_identities: list[EntityFinding]
    affected_devices: list[EntityFinding]
    ip_addresses_and_locations: list[EntityFinding]
    suspicious_signin_activity: list[Finding]
    authentication_findings: list[Finding]
    privilege_and_role_findings: list[Finding]
    defender_xdr_findings: list[Finding]
    sentinel_findings: list[Finding]
    gcp_findings: list[Finding]
    azure_activity_findings: list[Finding]
    supporting_evidence: list[EvidenceCitation]
    contradicting_evidence: list[EvidenceCitation]
    timeline: list[TimelineEntry]
    blast_radius: BlastRadius
    indicators_of_compromise: list[IndicatorOfCompromise]
    false_positive_assessment: FalsePositiveAssessment
    missing_evidence: list[str]
    limitations: list[str]
    risk_assessment: RiskAssessment
    hypotheses: list[Hypothesis] = Field(
        description="Competing explanations, at least one malicious and one benign, each evaluated against evidence.")


class ResponsePlanLLM(BaseModel):
    """Output of the response planner agent. Proposals only."""

    recommended_next_steps: list[Recommendation]
    recommended_containment_actions: list[ContainmentRecommendation]
    eradication_and_recovery_steps: list[Recommendation]
    analyst_decision_requirements: list[str]


FINDING_SECTIONS = (
    "suspicious_signin_activity",
    "authentication_findings",
    "privilege_and_role_findings",
    "defender_xdr_findings",
    "sentinel_findings",
    "gcp_findings",
    "azure_activity_findings",
)
ENTITY_SECTIONS = ("affected_identities", "affected_devices", "ip_addresses_and_locations")
