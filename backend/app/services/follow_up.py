"""Follow-up checks the investigation agent may request for unresolved hypotheses.

The agent picks check IDs from a fixed enum (models.investigation_report.FollowUpCheck). Code decides the query
template, the entities (the case's own, at most 3 per kind) and the time window. Budgets bound every round.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

MAX_FOLLOW_UP_ROUNDS = 1
MAX_FOLLOW_UP_QUERIES = 12
FOLLOW_UP_DEADLINE_SECONDS = 90

# check_id -> (KQL template, entity kind, look-back ending at the evidence window end; None = the evidence window,
#              evidence table, evidence category)
FOLLOW_UP_CHECKS: dict[str, tuple[str, str, timedelta | None, str, str]] = {
    "risk_history_90d": ("risk_by_user", "upn", timedelta(days=90), "AADUserRiskEvents", "identity_risk"),
    "user_changes_30d": ("audit_by_user", "upn", timedelta(days=30), "AuditLogs", "directory_audit"),
    "signin_failures_30d": ("signin_failures_by_user", "upn", timedelta(days=30), "signin_failures", "authentication"),
    "azure_activity_from_ip": ("activity_by_ip", "ip", None, "AzureActivity", "azure_activity"),
}


def requested_checks(report: dict[str, Any] | None) -> list[str]:
    """Checks asked for by unresolved hypotheses, each once, in the order first asked."""
    checks: list[str] = []
    for h in (report or {}).get("hypotheses") or []:
        if h.get("status") == "unresolved":
            checks += [c for c in h.get("checks_needed") or [] if c in FOLLOW_UP_CHECKS and c not in checks]
    return checks
