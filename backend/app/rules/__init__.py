"""Privilege rules kept as data (risk_rules.json), so they can change without code changes."""

from __future__ import annotations

import json
from pathlib import Path

_RULES = json.loads((Path(__file__).with_name("risk_rules.json")).read_text(encoding="utf-8"))

DIRECTORY_ROLES_WHEN_UNFLAGGED = frozenset(_RULES["directory_roles_when_unflagged"])
AZURE_PRIVILEGED_OPERATIONS = tuple(op.lower() for op in _RULES["azure_privileged_operations"])
AZURE_ROLES_WHEN_DEFINITION_UNREAD = frozenset(_RULES["azure_roles_when_definition_unread"])
HIGH_IMPACT_APP_PERMISSIONS = frozenset(_RULES["high_impact_app_permissions"])


def directory_role_privileged(role: dict) -> bool:
    """The tenant's isPrivileged flag; the rules file only when the tenant gives none."""
    flag = role.get("is_privileged")
    return flag if isinstance(flag, bool) else role.get("role") in DIRECTORY_ROLES_WHEN_UNFLAGGED


def azure_assignment_privileged(assignment: dict) -> bool:
    flag = assignment.get("privileged")
    return flag if isinstance(flag, bool) else assignment.get("role") in AZURE_ROLES_WHEN_DEFINITION_UNREAD
