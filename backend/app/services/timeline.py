"""Unified incident timeline across identity, cloud, endpoint and alert evidence (deterministic)."""

from __future__ import annotations

from typing import Any

from app.repositories.memory import EvidenceRecord

DOMAINS = {
    "SigninLogs": "authentication", "ServicePrincipalSignIn": "authentication",
    "AuditLogs": "identity_change", "ChangeRegistry": "identity_change",
    "AzureActivity": "cloud_resource", "GCPAuditLogs": "cloud_resource", "iam_and_audit": "cloud_resource",
    "AADUserRiskEvents": "risk", "riskDetections": "risk",
    "device_alert": "endpoint", "DeviceAlert": "endpoint",
    "sentinel_alert": "alert", "AlertEvidence": "alert",
    "IdentityLogonEvents": "authentication", "EmailEvents": "email", "CloudAppEvents": "cloud_app",
    "DeviceNetworkEvents": "endpoint", "DeviceLogonEvents": "endpoint", "DeviceProcessEvents": "endpoint",
    "EmailAttachmentInfo": "email", "BehaviorAnalytics": "behavior",
}


def _summary(e: EvidenceRecord) -> str:
    f = e.normalized_fields
    match e.source_type:
        case "SigninLogs":
            outcome = "succeeded" if str(f.get("ResultType")) == "0" else f"failed ({f.get('ResultType')})"
            return f"Sign-in {outcome}: {f.get('UserPrincipalName')} from {f.get('IPAddress')} to {f.get('AppDisplayName')}"
        case "AuditLogs":
            return f"{f.get('OperationName')} ({f.get('Result')})"
        case "AzureActivity":
            return f"{f.get('OperationNameValue')} ({f.get('ActivityStatusValue')}) on {f.get('ResourceId')}"
        case "AADUserRiskEvents":
            return f"Risk detection {f.get('RiskEventType')} ({f.get('RiskLevel')})"
        case "device_alert" | "DeviceAlert":
            return f"Defender alert: {f.get('title')} ({f.get('severity')})"
        case "sentinel_alert":
            return f"Sentinel alert: {f.get('alert_display_name')}"
        case "AlertEvidence":
            return f"{f.get('ServiceSource')} alert: {f.get('Title')} ({f.get('Severity')})"
        case "IdentityLogonEvents":
            reason = f" ({f['FailureReason']})" if f.get("FailureReason") else ""
            return f"{f.get('ActionType')} to {f.get('Application')} from {f.get('IPAddress')}{reason}"
        case "EmailEvents":
            return f"Email from {f.get('SenderFromAddress')}: {f.get('ThreatTypes')} ({f.get('DeliveryAction')})"
        case "CloudAppEvents":
            return f"{f.get('Application')}: {f.get('ActionType')} from {f.get('IPAddress')}"
        case "DeviceNetworkEvents":
            return f"{f.get('DeviceName')} {f.get('ActionType')} {f.get('RemoteUrl') or ''}:{f.get('RemotePort')} by {f.get('InitiatingProcessFileName')}"
        case "DeviceLogonEvents":
            return f"Logon to {f.get('DeviceName')} by {f.get('InitiatingProcessAccountUpn') or f.get('AccountName')} ({f.get('LogonType')})"
        case "DeviceProcessEvents":
            return f"{f.get('FileName')} ran on {f.get('DeviceName')} as {f.get('AccountUpn') or 'unknown account'}"
        case "EmailAttachmentInfo":
            return f"Attachment {f.get('FileName')} from {f.get('SenderFromAddress')}: {f.get('ThreatTypes')} {f.get('ThreatNames') or ''}"
        case "BehaviorAnalytics":
            return f"UEBA: {f.get('ActivityType')} {f.get('ActionType')}, investigation priority {f.get('InvestigationPriority')}"
    return f"{e.source_type} record"


def duplicate_detections(evidence: list[EvidenceRecord]) -> dict[str, str]:
    """Defender alerts that repeat a Sentinel alert (same title), and further evidence rows of one XDR alert:
    duplicate evidence ID -> the evidence ID it repeats."""
    sentinel = {str(e.normalized_fields.get("alert_display_name") or "").lower(): e.evidence_id
                for e in evidence if e.source_type == "sentinel_alert" and e.normalized_fields.get("alert_display_name")}
    duplicates = {e.evidence_id: sentinel[title] for e in evidence if e.source_type in {"device_alert", "DeviceAlert"}
                  if (title := str(e.normalized_fields.get("title") or "").lower()) in sentinel}
    first_row: dict[str, str] = {}
    for e in evidence:
        if e.source_type != "AlertEvidence":
            continue
        title = str(e.normalized_fields.get("Title") or "").lower()
        alert_id = str(e.normalized_fields.get("AlertId") or e.evidence_id)
        if title in sentinel:
            duplicates[e.evidence_id] = sentinel[title]
        elif alert_id in first_row:
            duplicates[e.evidence_id] = first_row[alert_id]
        else:
            first_row[alert_id] = e.evidence_id
    return duplicates


def build_timeline(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    duplicates = duplicate_detections(evidence)
    events = [
        {"time": e.event_timestamp.isoformat(), "domain": DOMAINS[e.source_type], "summary": _summary(e),
         "evidence_ids": [e.evidence_id], "duplicate_of": duplicates.get(e.evidence_id)}
        for e in evidence
        if e.source_type in DOMAINS and e.collection_status == "collected"
        and e.normalized_fields.get("result") != "NO MATCHING RECORDS"
    ]
    return sorted(events, key=lambda t: t["time"])
