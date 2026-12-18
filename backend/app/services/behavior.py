"""Identity behaviour against its own history (explainable statistics, no ML), plus native Sentinel UEBA.

Baselines are aggregated KQL queries ending where the evidence window starts, so suspected activity never trains
them: `signin_baseline_by_user` (country, app, hour, ASN) for people and `sp_signin_baseline` (resource, IP, hour)
for service principals and managed identities, widened when the first window is too thin (UEBA_BASELINE_DAYS).
Daily volumes (`signin_daily_by_user`) use the modified z-score (median and MAD). Every anomaly states what was
observed, what the history shows and why it differs. Anomalies are supporting observations, never proof.
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from statistics import median
from typing import Any

from app.repositories.memory import EvidenceRecord

MIN_BASELINE_SIGNINS = 10
MIN_BASELINE_DAYS = 3
RARE_SHARE = 0.02  # a value seen in under 2% of baseline sign-ins is rare
ROBUST_Z = 3.5  # modified z-score threshold (Iglewicz and Hoaglin)
UEBA_HIGH_PRIORITY = 7  # BehaviorAnalytics InvestigationPriority is 0-10
NOT_PROOF = "An anomaly is a difference from this identity's own history, not proof of compromise."
# significance of a never-seen value and of a rare value, per behavioural model
SIGNIFICANCE = {"human": ("medium", "low"), "privileged": ("high", "medium"),
                "service_principal": ("high", "medium"), "managed_identity": ("high", "medium")}
HUMAN_DIMENSIONS = (("country", "Country"), ("network (ASN)", "ASN"), ("app", "AppDisplayName"), ("hour (UTC)", "Hour"))
WORKLOAD_DIMENSIONS = (("resource", "Resource"), ("IP address", "IPAddress"), ("hour (UTC)", "Hour"))
LEGACY = {"country": "new_countries", "app": "new_apps", "hour (UTC)": "unusual_hours", "network (ASN)": "new_asns"}
UEBA_TABLES = ("BehaviorAnalytics", "IdentityInfo", "UserPeerAnalytics")


def _days(rows: list[dict[str, Any]]) -> set[str] | None:
    """Distinct days with sign-ins; None for rows from before the query returned days."""
    if not rows or "Days" not in rows[0]:
        return None
    found: set[str] = set()
    for r in rows:
        value = r.get("Days")
        found.update(json.loads(value) if isinstance(value, str) else value or [])
    return found


def baseline_sufficient(rows: list[dict[str, Any]], min_signins: int = MIN_BASELINE_SIGNINS,
                        min_days: int = MIN_BASELINE_DAYS) -> bool:
    days = _days(rows)
    return sum(int(r.get("SignIns") or 0) for r in rows) >= min_signins and (days is None or len(days) >= min_days)


def _country(signin: EvidenceRecord) -> str:
    try:
        return str(json.loads(signin.normalized_fields.get("LocationDetails") or "{}").get("countryOrRegion") or "")
    except (json.JSONDecodeError, AttributeError):
        return ""


def _observed(e: EvidenceRecord, workload: bool) -> dict[str, Any]:
    f = e.normalized_fields
    if workload:
        return {"resource": f.get("ResourceDisplayName"), "IP address": f.get("IPAddress"), "hour (UTC)": e.event_timestamp.hour}
    return {"country": _country(e), "network (ASN)": str(f.get("AutonomousSystemNumber") or "") or None,
            "app": f.get("AppDisplayName"), "hour (UTC)": e.event_timestamp.hour}


def _volume(daily: EvidenceRecord, kind: str) -> list[dict[str, Any]]:
    """Daily successes and failures in the evidence window against the baseline days (quiet days count as 0)."""
    f = daily.normalized_fields
    start, split = date.fromisoformat(str(f["baseline_start"])[:10]), date.fromisoformat(str(f["window_start"])[:10])
    counts = {str(r.get("Day"))[:10]: r for r in f.get("rows") or []}
    history = [(start + timedelta(days=i)).isoformat() for i in range((split - start).days)]
    recent = [d for d in counts if d >= split.isoformat()]
    found = []
    for column, dimension in (("Success", "successful sign-ins per day"), ("Failure", "failed sign-ins per day")):
        base = [int(counts.get(d, {}).get(column) or 0) for d in history]
        if not base:
            continue
        observed = max((int(counts[d].get(column) or 0) for d in recent), default=0)
        mid = median(base)
        mad = median(abs(x - mid) for x in base)
        score = 0.6745 * (observed - mid) / mad if mad else None
        # A flat history has MAD 0; then only a day at least twice the busiest baseline day counts.
        if observed > mid and (observed >= 2 * max(max(base), 1) if score is None else score >= ROBUST_Z):
            found.append({"dimension": dimension, "observed": observed,
                          "expected": f"median {mid:g} per day, highest {max(base)} over {len(base)} days",
                          "reason": "at least twice the busiest baseline day" if score is None else
                          f"modified z-score {score:.1f} (threshold {ROBUST_Z})",
                          "significance": SIGNIFICANCE[kind][0], "evidence_ids": [daily.evidence_id]})
    return found


def compare_behavior(evidence: list[EvidenceRecord], privileged: set[str] | frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """One profile per baselined identity: kind, data quality, anomalies with observed vs expected, limitations."""
    recent: dict[str, list[EvidenceRecord]] = {}
    daily: dict[str, EvidenceRecord] = {}
    for e in evidence:
        f = e.normalized_fields
        if e.collection_status != "collected":
            continue
        if e.source_type == "signin_daily":
            daily[str(f.get("entity")).lower()] = e
        elif str(f.get("ResultType")) != "0":
            continue
        elif e.source_type == "SigninLogs":
            recent.setdefault(str(f.get("UserPrincipalName") or "").lower(), []).append(e)
        elif e.source_type == "ServicePrincipalSignIn":
            for key in {str(f.get("ServicePrincipalId") or "").lower(), str(f.get("AppId") or "").lower()} - {""}:
                recent.setdefault(key, []).append(e)
    privileged_lower = {p.lower() for p in privileged}
    results = []
    for base in (e for e in evidence if e.source_type in {"signin_baseline", "sp_signin_baseline"}):
        f = base.normalized_fields
        identity = str(f.get("entity") or (base.entity_references or [""])[0])
        rows = f.get("rows") or []
        workload = base.source_type == "sp_signin_baseline"
        kind = ("managed_identity" if any(r.get("SignInType") == "AADManagedIdentitySignInLogs" for r in rows)
                else "service_principal") if workload else "privileged" if identity.lower() in privileged_lower else "human"
        result: dict[str, Any] = {"user": identity, "kind": kind, "baseline_signins": 0, "status": "baseline not available",
                                  "data_quality": "unavailable", "anomalies": [], "limitations": [NOT_PROOF],
                                  "new_countries": [], "new_apps": [], "unusual_hours": [], "new_asns": [],
                                  "evidence_ids": [base.evidence_id]}
        results.append(result)
        if base.collection_status != "collected":
            continue
        days = _days(rows)
        total = sum(int(r.get("SignIns") or 0) for r in rows)
        result["baseline_signins"] = total
        result |= {"window_days": f.get("window_days"), "truncated": bool(f.get("truncated")),
                   "days_with_signins": None if days is None else len(days),
                   "coverage": round(len(days) / f["window_days"], 2) if days is not None and f.get("window_days") else None}
        if not baseline_sufficient(rows, int(f.get("min_signins") or MIN_BASELINE_SIGNINS),
                                   int(f.get("min_days") or MIN_BASELINE_DAYS)):
            result |= {"status": "insufficient baseline", "data_quality": "insufficient"}
            result["limitations"].append("Too little history to compare against; no anomaly is reported.")
            continue
        result["status"] = "compared"
        result["data_quality"] = "limited" if result["truncated"] or (result["coverage"] or 0) < 0.5 else "good"
        if result["truncated"]:
            result["limitations"].append("Baseline was cut at 200 groups; rare values may be over-reported.")
        dimensions = WORKLOAD_DIMENSIONS if workload else HUMAN_DIMENSIONS
        counts: dict[str, dict[str | None, int]] = {name: {} for name, _ in dimensions}
        for r in rows:
            for name, col in dimensions:
                value = str(r.get(col)) if r.get(col) not in (None, "") else None
                counts[name][value] = counts[name].get(value, 0) + int(r.get("SignIns") or 0)
        found: dict[tuple[str, str], dict[str, Any]] = {}
        for s in recent.get(identity.lower(), []):
            for name, value in _observed(s, workload).items():
                seen = counts[name]
                if value in (None, "") or (name == "network (ASN)" and not set(seen) - {None}):
                    continue  # older baselines have no ASN column
                n = seen.get(str(value), 0)
                if n / total >= RARE_SHARE:
                    continue
                key = (name, str(value))
                if key not in found:
                    top = sorted(((v, c) for v, c in seen.items() if v), key=lambda x: -x[1])[:3]
                    found[key] = {"dimension": name, "observed": value,
                                  "expected": ", ".join(f"{v} ({int(100 * c / total)}%)" for v, c in top),
                                  "reason": f"never seen in the {f.get('window_days')}-day baseline" if n == 0
                                  else f"seen in {int(100 * n / total)}% of baseline sign-ins",
                                  "significance": SIGNIFICANCE[kind][0 if n == 0 else 1],
                                  "evidence_ids": [base.evidence_id]}
                    if n == 0 and name in LEGACY:
                        result[LEGACY[name]].append(value)
                found[key]["evidence_ids"].append(s.evidence_id)
        result["anomalies"] = list(found.values())
        if identity.lower() in daily:
            result["anomalies"] += _volume(daily[identity.lower()], kind)
        elif not workload:
            result["limitations"].append("Daily sign-in volume was not collected.")
        if not workload:
            result["limitations"].append("Networks come from each sign-in record; current IP enrichment is not historical ownership.")
        result["evidence_ids"] += list(dict.fromkeys(i for a in result["anomalies"] for i in a["evidence_ids"]
                                                     if i not in result["evidence_ids"]))
    return results


def _insights(raw: Any) -> list[str]:
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw or {}
    except json.JSONDecodeError:
        return []
    return sorted(k for k, v in data.items() if v is True or str(v).lower() == "true") if isinstance(data, dict) else []


def summarize_native_ueba(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    """Microsoft Sentinel UEBA per identity: prioritised activities with their insights, profile and peers."""
    users: dict[str, dict[str, Any]] = {}
    for e in (e for e in evidence if e.source_type in UEBA_TABLES):
        f = e.normalized_fields
        name = str(f.get("UserPrincipalName") or f.get("AccountUPN") or f.get("entity") or (e.entity_references or [""])[0])
        u = users.setdefault(name.lower(), {"identity": name, "tables": {}, "activities": [], "profile": {}, "peers": [],
                                            "max_priority": None, "limitations": [], "evidence_ids": []})
        if e.collection_status != "collected":
            u["tables"][e.source_type] = "unavailable"
            u["limitations"].append(f"{e.source_type} could not be read ({f.get('error_category') or e.collection_status}); "
                                    "native UEBA coverage is reduced.")
            continue
        u["tables"].setdefault(e.source_type, "empty")
        if f.get("result") == "NO MATCHING RECORDS":
            continue
        u["tables"][e.source_type] = "rows"
        u["evidence_ids"].append(e.evidence_id)
        if e.source_type == "BehaviorAnalytics":
            priority = int(f.get("InvestigationPriority") or 0)
            u["max_priority"] = max(u["max_priority"] or 0, priority)
            u["activities"].append({"time": e.event_timestamp.isoformat(), "activity": f.get("ActivityType"),
                                    "action": f.get("ActionType"), "priority": priority,
                                    "source_ip": f.get("SourceIPAddress"), "location": f.get("SourceIPLocation"),
                                    "insights": _insights(f.get("ActivityInsights")), "evidence_id": e.evidence_id})
        elif e.source_type == "IdentityInfo":
            u["profile"] = {k: v for k, v in f.items() if k not in {"AccountUPN", "TimeGenerated"}}
        else:
            u["peers"].append((int(f.get("Rank") or 0), f.get("PeerUserPrincipalName")))
    for u in users.values():
        tables = u.pop("tables")
        u["status"] = ("available" if "rows" in tables.values() else
                       "unavailable" if set(tables.values()) == {"unavailable"} else "no records")
        if u["status"] == "no records":
            u["limitations"].append("UEBA returned no records for this identity; that is not proof of normal behaviour.")
        u["activities"] = sorted(u["activities"], key=lambda a: -a["priority"])[:10]
        u["peers"] = [p for _, p in sorted(u["peers"])]
    return list(users.values())
