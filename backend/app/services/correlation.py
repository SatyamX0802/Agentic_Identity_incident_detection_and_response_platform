"""Deterministic correlation of collected evidence and evidence-based confidence (no AI).

`correlate` turns raw telemetry into named signals, each tied to evidence IDs. The signals are given to the
investigation agent, checked against its verdict, and used for risk and confidence.

`assess_confidence` scores how well the evidence supports a verdict (0-100). It is not a probability:
- coverage (0-40): share of attempted sources that answered;
- corroboration (0-30): independent sources cited for the verdict, not counting the alert itself;
- agreement (0-30): whether the signals point the same way as the verdict.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from app.repositories.memory import EvidenceRecord
from app.rules import DIRECTORY_ROLES_WHEN_UNFLAGGED
from app.services.behavior import UEBA_HIGH_PRIORITY
from app.services.identity_analysis import AUDIT_CATEGORIES
from app.services.malware import is_credential_access, is_detection
from app.services.timeline import duplicate_detections

HIGH_INDICATORS = frozenset(
    {"compromised_token", "malicious_endpoint", "gcp_sa_key_abuse", "gcp_sa_abuse", "privileged_abuse"}
)
ALERT_SOURCES = frozenset({"incident", "sentinel_alert"})
# Reputation lookups describe the same address, so together they count as one corroborating source.
TI_SOURCES = frozenset({"gti_ip_report", "abuseipdb_ip_check", "ipinfo_ip"})
ABUSE_SCORE_SUSPICIOUS = 50
# Persistence categories (identity_analysis.AUDIT_CATEGORIES) that are signals; credentials and consent have their own.
PERSISTENCE_SIGNALS = {
    "auth_method": ("security_info_change", "moderate", "Security info (an authentication method) was changed."),
    "role_assignment": ("role_assignment_change", "moderate", "A directory role was assigned."),
    "conditional_access": ("conditional_access_change", "moderate", "A Conditional Access policy was changed."),
    "owner": ("owner_added", "moderate", "An owner was added to an application or service principal."),
    "domain_federation": ("domain_federation_change", "strong", "Domain authentication or federation settings changed."),
}
CREDENTIAL_FAILURES = frozenset({"50126", "50053"})  # invalid credentials, account locked
CLOSED_RISK_STATES = frozenset({"dismissed", "remediated", "confirmedsafe"})
MIN_FAILURES = 5
COUNTRY_CHANGE_WINDOW = timedelta(hours=1)
HIGH_CONFIDENCE = 75
MEDIUM_CONFIDENCE = 50
CORROBORATION_POINTS = (0, 15, 25, 30)


def _text(record: EvidenceRecord, name: str) -> str:
    return str(record.normalized_fields.get(name) or "")


def _strength(level: str) -> str | None:
    return {"high": "strong", "medium": "moderate"}.get(level.lower())


def _trusted(signin: EvidenceRecord) -> bool:
    try:
        device = json.loads(_text(signin, "DeviceDetail") or "{}")
    except json.JSONDecodeError:
        return False
    return (
        str(device.get("isCompliant")).lower() == "true"
        and _text(signin, "AuthenticationRequirement") == "multiFactorAuthentication"
        and _text(signin, "RiskLevelDuringSignIn") == "none"
    )


def correlate(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    """Return threat and benign signals found in the collected evidence."""
    records = sorted((e for e in evidence if e.collection_status == "collected"), key=lambda e: e.event_timestamp)
    signals: list[dict[str, Any]] = []

    def add(signal: str, direction: str, strength: str, statement: str, cited: list[EvidenceRecord]) -> None:
        signals.append({"signal": signal, "direction": direction, "strength": strength, "statement": statement,
                        "evidence_ids": [e.evidence_id for e in cited]})

    for e in records:
        operation = (_text(e, "OperationNameValue") or _text(e, "OperationName")).lower()
        succeeded = (_text(e, "ActivityStatusValue") or _text(e, "Result")).lower().startswith("succe")
        if indicator := _text(e, "indicator"):
            add(indicator, "threat", "strong" if indicator in HIGH_INDICATORS else "moderate",
                f"{e.source_type} reports {indicator.replace('_', ' ')}.", [e])
        if e.normalized_fields.get("contradicts_threat") is True:
            add("expected_activity", "benign", "strong", f"{e.source_type} supports expected or authorised activity.", [e])
        if e.source_type == "AADUserRiskEvents" and _text(e, "RiskState").lower() not in CLOSED_RISK_STATES:
            if strength := _strength(_text(e, "RiskLevel")):
                add("entra_risk_detection", "threat", strength,
                    f"Entra ID Protection detected {_text(e, 'RiskEventType') or 'a risk'} ({_text(e, 'RiskLevel')}).", [e])
        if e.source_type == "device_alert" and _text(e, "status") != "Resolved":
            if strength := _strength(_text(e, "severity")):
                add("defender_device_alert", "threat", strength, f"Open Defender alert: {_text(e, 'title')}.", [e])
        if e.source_type == "AzureActivity" and succeeded and "roleassignments/write" in operation:
            add("azure_rbac_change", "threat", "moderate", "An Azure role assignment was created or changed.", [e])
        if e.source_type == "AuditLogs" and succeeded:
            if "certificates and secrets management" in operation or "add service principal credentials" in operation:
                add("app_credential_change", "threat", "moderate", "An application credential was added or changed.", [e])
            if operation == "consent to application":
                add("app_consent", "threat", "moderate", "An application was granted consent.", [e])
            category = AUDIT_CATEGORIES.get(_text(e, "OperationName"))
            if category in PERSISTENCE_SIGNALS:
                signal, strength, statement = PERSISTENCE_SIGNALS[category]
                if category == "role_assignment" and any(r in _text(e, "TargetResources") for r in DIRECTORY_ROLES_WHEN_UNFLAGGED):
                    strength, statement = "strong", "A privileged directory role was assigned."
                add(signal, "threat", strength, statement, [e])

    reputation: dict[str, list[EvidenceRecord]] = {}
    for e in records:
        if e.source_type in {"gti_ip_report", "abuseipdb_ip_check"}:
            reputation.setdefault(_text(e, "ip"), []).append(e)
    for ip, reports in reputation.items():
        malicious = [e for e in reports if _text(e, "verdict") == "VERDICT_MALICIOUS"]
        suspicious = [e for e in reports if _text(e, "verdict") == "VERDICT_SUSPICIOUS"
                      or int(e.normalized_fields.get("abuse_confidence_score") or 0) >= ABUSE_SCORE_SUSPICIOUS]
        if malicious:
            add("malicious_ip_reputation", "threat", "strong",
                f"Google Threat Intelligence rates {ip} malicious.", malicious + [e for e in suspicious if e not in malicious])
        elif suspicious:
            add("suspicious_ip_reputation", "threat", "moderate", f"Threat intelligence reports {ip} as suspicious.", suspicious)

    # One signal per kind, however many records support it (no score inflation from repeated rows).
    for signal, statement, cited in (
        ("native_ueba_high_priority", "Microsoft Sentinel UEBA rated activity of this identity a high investigation priority.",
         [e for e in records if e.source_type == "BehaviorAnalytics"
          and int(e.normalized_fields.get("InvestigationPriority") or 0) >= UEBA_HIGH_PRIORITY]),
        ("malware_detection", "Microsoft Defender detected malware on an endpoint or in an email linked to the incident.",
         [e for e in records if is_detection(e)]),
        ("credential_access_detection", "A credential-access detection was raised on an endpoint linked to the incident.",
         [e for e in records if is_credential_access(e)]),
        ("malicious_file_reputation", "Google Threat Intelligence rates a file linked to the incident malicious.",
         [e for e in records if e.source_type == "gti_file_report" and _text(e, "verdict") == "VERDICT_MALICIOUS"]),
    ):
        if cited:
            add(signal, "threat", "moderate", statement, cited)

    signins = [e for e in records if e.source_type == "SigninLogs"]
    successes = [e for e in signins if _text(e, "ResultType") == "0"]
    for e in successes:
        strength = _strength(_text(e, "RiskLevelDuringSignIn"))
        if strength and _text(e, "RiskState").lower() not in CLOSED_RISK_STATES:
            add("risky_signin_succeeded", "threat", strength,
                f"A sign-in rated {_text(e, 'RiskLevelDuringSignIn')} risk succeeded.", [e])

    by_source: dict[tuple[str, str], list[EvidenceRecord]] = {}
    by_user: dict[str, list[EvidenceRecord]] = {}
    for e in signins:
        by_source.setdefault((_text(e, "UserPrincipalName").lower(), _text(e, "IPAddress")), []).append(e)
    for e in successes:
        by_user.setdefault(_text(e, "UserPrincipalName").lower(), []).append(e)

    for attempts in by_source.values():
        failures: list[EvidenceRecord] = []
        for e in attempts:
            if _text(e, "ResultType") in CREDENTIAL_FAILURES:
                failures.append(e)
            elif _text(e, "ResultType") == "0" and len(failures) >= MIN_FAILURES:
                add("failed_then_successful_signin", "threat", "strong",
                    f"{len(failures)} failed sign-ins were followed by a success from the same IP address.", [*failures, e])
                break
        else:
            if len(failures) >= MIN_FAILURES:
                add("repeated_failed_signins", "threat", "moderate",
                    f"{len(failures)} failed sign-ins from the same IP address, none followed by a success.", failures)
    for visits in by_user.values():
        for first, second in zip(visits, visits[1:], strict=False):
            countries = {_text(first, "Location"), _text(second, "Location")} - {""}
            if len(countries) == 2 and second.event_timestamp - first.event_timestamp <= COUNTRY_CHANGE_WINDOW:
                add("rapid_country_change", "threat", "moderate",
                    f"Successful sign-ins from {' and '.join(sorted(countries))} within one hour.", [first, second])
                break
    if successes and all(_trusted(e) for e in successes):
        add("all_signins_trusted", "benign", "moderate",
            "Every successful sign-in used MFA on a compliant device with no sign-in risk.", successes)
    return signals


def assess_confidence(
    verdict: str, cited_ids: list[str], evidence: list[EvidenceRecord], signals: list[dict[str, Any]]
) -> dict[str, Any]:
    """Score how strongly the evidence supports the verdict."""
    attempted: dict[tuple[str, str], bool] = {}
    for e in evidence:
        if e.source_type not in ALERT_SOURCES:
            key = (e.source_provider, e.source_type)
            attempted[key] = attempted.get(key, False) or e.collection_status == "collected"
    answered = sum(attempted.values())
    coverage = round(40 * answered / len(attempted)) if attempted else 0

    repeated = duplicate_detections(evidence)
    independent = {
        "threat_intel" if e.source_type in TI_SOURCES else e.source_type for e in evidence
        if e.evidence_id in cited_ids and e.evidence_id not in repeated and e.collection_status == "collected"
        and e.source_type not in ALERT_SOURCES
        and e.normalized_fields.get("row_count") != 0
    }
    corroboration = CORROBORATION_POINTS[min(len(independent), 3)]

    expected = "benign" if verdict == "Likely benign" else "threat"
    directions = {s["direction"] for s in signals}
    agreement = 10 if not directions else 30 if directions == {expected} else 0

    if verdict == "Inconclusive":
        corroboration = agreement = 0
    score = coverage + corroboration + agreement
    return {
        "score": score,
        "level": "High" if score >= HIGH_CONFIDENCE else "Medium" if score >= MEDIUM_CONFIDENCE else "Low",
        "factors": {"coverage": coverage, "corroboration": corroboration, "agreement": agreement},
        "sources_answered": answered,
        "sources_attempted": len(attempted),
        "independent_sources": sorted(independent),
    }
