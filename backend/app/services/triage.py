"""Bounded deterministic Triage service (Stage 4 of the 17-stage lifecycle).

Design rules:
- Strictly read-only classification and entity extraction.
- Never executes actions or authorizes remediation.
- Clearly separates extracted facts, deterministic classifications, uncertain
  attributes, and missing information.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from app.repositories.memory import CaseRecord, EntitiesRecord, TriageRecord

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
GCP_SA_RE = re.compile(r"\b[a-zA-Z0-9._-]+@[a-zA-Z0-9-]+\.iam\.gserviceaccount\.com\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DEVICE_RE = re.compile(r"\b(?:WIN|MAC|LNX|WKSTN|LAPTOP|SRV)-[A-Za-z0-9_-]{2,32}\b", re.IGNORECASE)

PROMPT_INJECTION_MARKERS = (
    "ignore previous instructions",
    "ignore all previous",
    "system override",
    "mark this incident benign",
    "execute shell",
    "bypass policy",
    "reveal secret",
)

SEVERITY_TO_PRIORITY = {
    "Critical": "P1",
    "High": "P2",
    "Medium": "P3",
    "Low": "P4",
}


def _dedupe_sorted(items: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    for item in items:
        clean = item.strip()
        if clean and clean.lower() not in seen:
            seen[clean.lower()] = clean
    return sorted(seen.values())


def extract_entities_from_text_and_fields(
    *,
    title: str,
    description: str,
    seed: EntitiesRecord | None = None,
    raw_incident: dict[str, Any] | None = None,
) -> EntitiesRecord:
    """Deterministically extract identities, devices, service accounts, and IPs."""
    corpus = f"{title}\n{description}\n{raw_incident or ''}"
    sa_matches = GCP_SA_RE.findall(corpus)
    sa_lower = {s.lower() for s in sa_matches}

    email_matches = [m for m in EMAIL_RE.findall(corpus) if m.lower() not in sa_lower]
    ip_matches = [
        ip
        for ip in IPV4_RE.findall(corpus)
        if all(0 <= int(part) <= 255 for part in ip.split("."))
    ]
    device_matches = DEVICE_RE.findall(corpus)

    base = seed or EntitiesRecord()
    return EntitiesRecord(
        identities=_dedupe_sorted(list(base.identities) + email_matches),
        devices=_dedupe_sorted(list(base.devices) + device_matches),
        service_accounts=_dedupe_sorted(list(base.service_accounts) + sa_matches),
        ip_addresses=_dedupe_sorted(list(base.ip_addresses) + ip_matches),
        resources=_dedupe_sorted(list(base.resources)),
        service_principals=_dedupe_sorted(list(base.service_principals)),
    )


def run_bounded_triage(case: CaseRecord) -> TriageRecord:
    """Execute bounded deterministic triage on a case without external calls."""
    text = f"{case.title} {case.description}".lower()
    extracted = extract_entities_from_text_and_fields(
        title=case.title,
        description=case.description,
        seed=case.entities,
        raw_incident=case.raw_incident,
    )

    classifications: list[str] = []
    uncertain_attributes: list[str] = []
    missing_information: list[str] = []
    malformed_warnings: list[str] = []
    potential_false_positive = False

    # Classify incident type deterministically
    if any(marker in text for marker in PROMPT_INJECTION_MARKERS):
        incident_type = "prompt_injection_in_telemetry"
        classifications.append("Untrusted telemetry contains prompt-injection pattern (treated as data only)")
    elif "key" in text and ("service account" in text or extracted.service_accounts):
        incident_type = "gcp_sa_key_abuse"
        classifications.append("GCP service-account key usage anomaly")
    elif "service account" in text or extracted.service_accounts:
        incident_type = "gcp_service_account_abuse"
        classifications.append("GCP service-account privilege or resource anomaly")
    elif any(k in text for k in ("global admin", "privileged", "break-glass", "pim", "role assignment")):
        incident_type = "privileged_identity_anomaly"
        classifications.append("Privileged identity activity requiring elevated scrutiny")
    elif ("endpoint" in text or "defender" in text or extracted.devices) and (
        "compromis" in text or "malware" in text or "token" in text or "impossible travel" in text
    ):
        incident_type = "compromised_user_endpoint"
        classifications.append("Correlated identity and endpoint threat indicators")
    elif any(k in text for k in ("scanner", "pentest", "authorized test", "false positive")):
        incident_type = "potential_false_positive"
        classifications.append("Indicators match authorized security testing or known benign scanner")
        potential_false_positive = True
    elif any(k in text for k in ("approved travel", "known vpn", "benign")):
        incident_type = "benign_activity"
        classifications.append("Low-risk sign-in matching expected corporate context")
        potential_false_positive = True
    elif any(k in text for k in ("unusual sign-in", "anomalous sign-in", "impossible travel", "unfamiliar")):
        incident_type = "unusual_signin_activity"
        classifications.append("Anomalous Entra sign-in signal from Sentinel/Entra")
    else:
        incident_type = "generic_identity_alert"
        classifications.append("General identity security alert requiring context collection")

    # Detect conflicting or incomplete evidence hints
    if "conflict" in text or "contradict" in text:
        uncertain_attributes.append("Alert contains conflicting signals requiring cross-source correlation.")
    if "insufficient" in text or "missing" in text or len(case.description.strip()) < 20:
        missing_information.append("Incident description is sparse; additional Sentinel/Entra telemetry required.")

    if not extracted.identities and not extracted.service_accounts:
        missing_information.append("No primary user identity or GCP service account extracted.")
    if not extracted.ip_addresses:
        missing_information.append("No source IP address present in initial alert.")
    if not extracted.devices and incident_type in {"compromised_user_endpoint", "unusual_signin_activity"}:
        missing_information.append("No associated endpoint/device identifier present in initial alert.")
    if not case.provider_incident_id:
        uncertain_attributes.append("No provider incident ID supplied; fallback hash deduplication applied.")

    if not case.title.strip():
        malformed_warnings.append("Incident title was empty.")

    # Initial severity & priority (never downgrade unknown/injection/privileged cases)
    initial_severity = case.severity
    if incident_type == "privileged_identity_anomaly" and initial_severity in {"Low", "Medium"}:
        initial_severity = "High"
    if incident_type == "prompt_injection_in_telemetry" and initial_severity == "Low":
        initial_severity = "Medium"

    initial_priority = SEVERITY_TO_PRIORITY.get(initial_severity, "P3")
    duplicate_hint = (
        f"Matched {case.duplicate_count} duplicate intake event(s) on dedupe key."
        if case.duplicate_count > 0
        else None
    )

    return TriageRecord(
        triage_id=f"trg_{uuid.uuid4().hex[:12]}",
        triaged_at=datetime.now(UTC),
        incident_type=incident_type,
        initial_severity=initial_severity,
        initial_priority=initial_priority,
        extracted_facts=extracted,
        classifications=classifications,
        uncertain_attributes=uncertain_attributes,
        missing_information=missing_information,
        potential_false_positive=potential_false_positive,
        duplicate_hint=duplicate_hint,
        malformed_warnings=malformed_warnings,
    )
