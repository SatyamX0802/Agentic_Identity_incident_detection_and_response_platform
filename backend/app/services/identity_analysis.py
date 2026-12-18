"""Deterministic identity analysis over collected evidence (no AI).

- `summarize_permissions`: verified permissions, potential (eligible) ones, and what could not be checked.
- `find_persistence_changes`: identity and configuration changes in the evidence window.
- `assess_non_human`: findings for service principals and managed identities.

Every result carries the evidence IDs it rests on. Changes are always `unreviewed`: the code never decides that a
change was authorised or malicious. Privilege comes from the tenant (directory role isPrivileged, Azure role
definition actions); app/rules/risk_rules.json decides only where the tenant gives no answer.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from app.repositories.memory import EvidenceRecord
from app.rules import (
    HIGH_IMPACT_APP_PERMISSIONS,
    azure_assignment_privileged,
    directory_role_privileged,
)
from app.services.evidence import normalize_utc_timestamp

NOT_READ = "Deny assignments were not read."
PERMISSION_SOURCES = frozenset({"directory_role_assignments", "eligible_roles", "azure_rbac_assignments",
                                "service_principal_app_roles", "oauth_grant", "active_role_schedules",
                                "azure_deny_assignments", "owned_service_principals"})


def _principal(e: EvidenceRecord) -> str:
    return str(e.normalized_fields.get("principal") or (e.entity_references or ["unknown"])[0])


def summarize_permissions(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    summaries: dict[str, dict[str, Any]] = {}

    def entry(e: EvidenceRecord, kind: str, name: str, scope: Any, privileged: bool, via: Any = None) -> dict[str, Any]:
        return {"kind": kind, "name": name, "scope": scope, "privileged": privileged, "via": via,
                "evidence_id": e.evidence_id}

    activations: dict[tuple[str, Any, Any], Any] = {}
    for e in evidence:
        if e.source_type == "active_role_schedules" and e.collection_status == "collected":
            for a in e.normalized_fields.get("active_schedules") or []:
                if a.get("assignment_type") == "Activated":
                    activations[(_principal(e), a.get("role_definition_id"), a.get("directory_scope_id"))] = a.get("end")
    for e in evidence:
        if e.source_type not in PERMISSION_SOURCES:
            continue
        s = summaries.setdefault(_principal(e), {"principal": _principal(e), "verified": [], "potential": [], "unknown": [],
                                                 "restrictions": []})
        f = e.normalized_fields
        if e.collection_status != "collected":
            s["unknown"].append(f"{e.source_type}: {f.get('error_category') or f.get('status')}")
        elif e.source_type == "directory_role_assignments":
            for r in f.get("active_roles") or []:
                item = entry(e, "directory_role", r["role"], r.get("directory_scope_id"), directory_role_privileged(r))
                until = activations.get((_principal(e), r.get("role_definition_id"), r.get("directory_scope_id")))
                s["verified"].append(item | ({"activated_until": until} if until else {}))
        elif e.source_type == "eligible_roles":
            s["potential"] += [entry(e, "eligible_directory_role", r["role"], r.get("directory_scope_id"),
                                     directory_role_privileged(r)) for r in f.get("eligible_roles") or []]
        elif e.source_type == "owned_service_principals":
            s["verified"] += [entry(e, "owns_service_principal", str(sp.get("displayName") or sp.get("id")), sp.get("id"), False)
                              for sp in f.get("owned") or []]
            if not f.get("complete"):
                s["unknown"].append(f"Service principal ownership: only the first {f.get('pages_read')} pages were read.")
        elif e.source_type == "azure_deny_assignments":
            s["restrictions"] += [{"name": d.get("name"), "scope": d.get("scope"), "actions": d.get("actions"),
                                   "evidence_id": e.evidence_id} for d in f.get("deny_assignments") or []]
            s["deny_read"] = True
        elif e.source_type == "azure_rbac_assignments":
            s["verified"] += [
                entry(e, "azure_role", a["role"] + (" (conditional)" if a.get("condition") else ""), a.get("scope"),
                      azure_assignment_privileged(a), a.get("inherited_from"))
                for a in f.get("assignments") or []
            ]
            if f.get("groups_not_checked"):
                s["unknown"].append(f"{f['groups_not_checked']} groups not checked for Azure roles.")
        elif e.source_type == "service_principal_app_roles":
            s["verified"] += [
                entry(e, "app_permission", r.get("permission") or f"app role {r.get('appRoleId')}",
                      r.get("resourceDisplayName"), r.get("permission") in HIGH_IMPACT_APP_PERMISSIONS)
                for r in f.get("app_roles") or []
            ]
        elif e.source_type == "oauth_grant":
            s["verified"] += [entry(e, "delegated_grant", scope, f.get("clientId"), scope in HIGH_IMPACT_APP_PERMISSIONS)
                              for scope in str(f.get("scope") or "").split()]
        if e.source_type == "azure_rbac_assignments":
            s["rbac_read"] = True
    for s in summaries.values():
        if s.pop("rbac_read", False) and not s.pop("deny_read", False):
            s["unknown"].append(NOT_READ)
        s.pop("deny_read", None)
    return list(summaries.values())


# Microsoft Entra audit activity names (Microsoft Learn audit activity reference, checked 2026-12-15).
AUDIT_CATEGORIES = {
    **dict.fromkeys(("User registered security info", "Admin registered security info", "User updated security info",
                     "Admin updated security info", "User deleted security info", "Admin deleted security info"),
                    "auth_method"),
    **dict.fromkeys(("Add member to role", "Add eligible member to role",
                     "Add member to role completed (PIM activation)"), "role_assignment"),
    "Add member to group": "group_membership",
    **dict.fromkeys(("Update application - Certificates and secrets management", "Add service principal credentials"),
                    "app_credential"),
    **dict.fromkeys(("Add owner to application", "Add owner to service principal"), "owner"),
    **dict.fromkeys(("Consent to application", "Add app role assignment to service principal",
                     "Add delegated permission grant"), "consent"),
    **dict.fromkeys(("Add Conditional Access policy", "Update Conditional Access policy",
                     "Delete Conditional Access policy"), "conditional_access"),
    **dict.fromkeys(("Set domain authentication", "Set federation settings on domain"), "domain_federation"),
}


def _initiator(raw: Any) -> str | None:
    try:
        initiated = json.loads(raw) if isinstance(raw, str) else raw or {}
    except json.JSONDecodeError:
        return None
    user, app = initiated.get("user") or {}, initiated.get("app") or {}
    return user.get("userPrincipalName") or app.get("displayName") or app.get("servicePrincipalId")


def _after(value: Any, since: datetime) -> bool:
    try:
        return value is not None and normalize_utc_timestamp(value) > since
    except ValueError:
        return False


def find_persistence_changes(evidence: list[EvidenceRecord], since: datetime) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []

    def change(category: str, operation: str, time: Any, initiated_by: Any, targets: list[str],
               e: EvidenceRecord, key: str | None = None) -> None:
        if key and (same := next((c for c in changes if c.get("key") == key), None)):
            same["evidence_ids"].append(e.evidence_id)
            return
        changes.append({"category": category, "operation": operation, "time": time, "initiated_by": initiated_by,
                        "targets": targets, "status": "unreviewed", "evidence_ids": [e.evidence_id], "key": key})

    current = [e for e in evidence if e.collection_status == "collected"]
    credential_ids = {
        str(c["key_id"]) for e in current if e.source_type in {"service_principal_profile", "application_credentials"}
        for c in e.normalized_fields.get("credentials") or [] if _after(c.get("start"), since) and c.get("key_id")
    }
    for e in current:
        f = e.normalized_fields
        if e.source_type == "AuditLogs" and str(f.get("Result", "")).lower().startswith("succe"):
            operation = str(f.get("OperationName") or "")
            if category := AUDIT_CATEGORIES.get(operation):
                targets = str(f.get("TargetResources") or "")
                key = next((k for k in credential_ids if k in targets), None) if category == "app_credential" else None
                change(category, operation, e.event_timestamp.isoformat(), _initiator(f.get("InitiatedBy")),
                       list(e.entity_references), e, key)
        elif e.source_type == "authentication_methods":
            for m in f.get("methods") or []:
                if _after(m.get("created"), since):
                    change("auth_method", f"{m.get('type')} registered", m["created"], None, [_principal(e)], e)
        elif e.source_type in {"service_principal_profile", "application_credentials"}:
            for c in f.get("credentials") or []:
                if _after(c.get("start"), since):
                    change("app_credential", f"{c.get('type')} credential added", c["start"], None, [_principal(e)], e,
                           str(c.get("key_id") or "") or None)
            for fed in f.get("federated_credentials") or []:
                change("federated_credential", f"present: {fed.get('name')} ({fed.get('issuer')})", None, None,
                       [_principal(e)], e)
    for c in changes:
        c.pop("key")
    return sorted(changes, key=lambda c: (c["time"] is None, str(c["time"] or "")))


LONG_LIVED = timedelta(days=730)
IDENTITY_KINDS = {"ManagedIdentity": "managed identity", "Application": "application"}


def assess_non_human(evidence: list[EvidenceRecord], tenant_id: str, now: datetime, since: datetime) -> list[dict]:
    by_sp: dict[str, dict[str, EvidenceRecord]] = {}
    for e in evidence:
        if e.source_type.startswith("service_principal_") and e.collection_status == "collected":
            by_sp.setdefault(_principal(e), {})[e.source_type] = e
    results = []
    for principal, records in by_sp.items():
        profile = records.get("service_principal_profile")
        if not profile:
            continue
        p = profile.normalized_fields
        kind = str(p.get("servicePrincipalType") or "")
        application = kind == "Application"
        owners = records.get("service_principal_owners")
        owner_list = owners.normalized_fields.get("owners") or [] if owners else None
        roles = records.get("service_principal_app_roles")
        high_impact = sorted({r.get("permission") for r in (roles.normalized_fields.get("app_roles") or [] if roles else [])}
                             & HIGH_IMPACT_APP_PERMISSIONS)
        creds = p.get("credentials") or []
        dates = [(normalize_utc_timestamp(c["start"]) if c.get("start") else None,
                  normalize_utc_timestamp(c["end"]) if c.get("end") else None) for c in creds]
        counts = {
            "total": len(creds),
            "expired": sum(1 for _, end in dates if end and end < now),
            "long_lived": sum(1 for start, end in dates if start and end and end - start > LONG_LIVED),
            "added_since": sum(1 for start, _ in dates if start and start > since),
        }
        multi_tenant = application and p.get("appOwnerOrganizationId") not in (None, tenant_id)
        findings = []
        if application and owner_list == []:
            findings.append("No owners recorded.")
        if multi_tenant:
            findings.append("Registered in another tenant (multi-tenant application).")
        if high_impact:
            findings.append(f"High-impact application permissions: {', '.join(high_impact)}.")
        for count, text in ((counts["added_since"], "added in the investigation window"),
                            (counts["long_lived"], "valid for more than 2 years"),
                            (counts["expired"], "still registered")):
            if count:
                noun = "expired credential" if text == "still registered" else "credential"
                findings.append(f"{count} {noun}{'s' if count > 1 else ''} {text}.")
        results.append({
            "principal": principal, "display_name": p.get("displayName"), "identity_kind": IDENTITY_KINDS.get(kind, kind),
            "multi_tenant": multi_tenant, "owners": owner_list, "high_impact_permissions": high_impact,
            "credentials": counts, "findings": findings, "evidence_ids": [r.evidence_id for r in records.values()],
        })
    return results


def summarize_threat_intel(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    """Per public IP: what each reputation source said, and which could not answer (never read as clean)."""
    by_ip: dict[str, dict[str, Any]] = {}
    for e in evidence:
        if e.source_type not in {"gti_ip_report", "abuseipdb_ip_check", "ipinfo_ip"}:
            continue
        ip = str(e.normalized_fields.get("ip") or (e.entity_references or [""])[0])
        entry = by_ip.setdefault(ip, {"ip": ip, "gti": None, "abuseipdb": None, "network": None, "unavailable": [],
                                      "status": "unknown", "evidence_ids": []})
        entry["evidence_ids"].append(e.evidence_id)
        f = e.normalized_fields
        if e.collection_status != "collected":
            entry["unavailable"].append(e.source_type)
        elif e.source_type == "gti_ip_report":
            entry["gti"] = {"verdict": f.get("verdict"), "threat_score": f.get("threat_score")}
        elif e.source_type == "abuseipdb_ip_check":
            entry["abuseipdb"] = {"score": f.get("abuse_confidence_score"), "reports": f.get("total_reports")}
        else:
            entry["network"] = {k: f.get(k) for k in ("asn", "as_name", "country")}
    for entry in by_ip.values():
        verdict = (entry["gti"] or {}).get("verdict")
        score = int((entry["abuseipdb"] or {}).get("score") or 0)
        if verdict == "VERDICT_MALICIOUS":
            entry["status"] = "malicious"
        elif verdict == "VERDICT_SUSPICIOUS" or score >= 50:
            entry["status"] = "suspicious"
        elif entry["gti"] or entry["abuseipdb"]:
            entry["status"] = "no reputation finding"
    return list(by_ip.values())
