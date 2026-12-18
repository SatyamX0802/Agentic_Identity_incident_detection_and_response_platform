"""Fixed action catalog identifiers and schemas shared across Investigation, Validator, Policy, and Executor.

The response planner may only propose actions from this catalog. Only `revoke_signin_sessions` may run without a
person (`requires_human_approval=False`), and only when the gate's other conditions hold.
Arbitrary actions, shell commands, or uncatalogued operations are strictly rejected.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CatalogActionSpec:
    action_id: str
    category: str  # "containment" | "eradication"
    provider: str
    target_type: str  # "user" | "device" | "gcp_sa_key" | "oauth_grant" | "service_principal" | "ip"
    risk_tier: str  # "Low" | "Medium" | "High" | "Critical"
    requires_human_approval: bool
    required_params: tuple[str, ...]
    description: str
    reversible: str  # "yes" | "partial" | "no"
    recovery_notes: str


ACTION_CATALOG: dict[str, CatalogActionSpec] = {
    "revoke_signin_sessions": CatalogActionSpec(
        action_id="revoke_signin_sessions",
        category="containment",
        provider="microsoft_graph",
        target_type="user",
        risk_tier="Low",
        requires_human_approval=False,
        required_params=("user_id",),
        description="POST /users/{id}/revokeSignInSessions — invalidates refresh tokens and session cookies.",
        reversible="yes",
        recovery_notes="User signs in again with valid MFA; verify access-token expiry behavior in tenant.",
    ),
    "mark_user_compromised": CatalogActionSpec(
        action_id="mark_user_compromised",
        category="containment",
        provider="microsoft_graph",
        target_type="user",
        risk_tier="Medium",
        requires_human_approval=True,
        required_params=("user_id",),
        description="POST /identityProtection/riskyUsers/confirmCompromised — sets Entra user risk to high.",
        reversible="yes",
        recovery_notes="Dismiss risk via POST /identityProtection/riskyUsers/dismiss after verification.",
    ),
    "isolate_device": CatalogActionSpec(
        action_id="isolate_device",
        category="containment",
        provider="microsoft_defender_endpoint",
        target_type="device",
        risk_tier="High",
        requires_human_approval=True,
        required_params=("device_id", "isolation_type"),
        description="POST /api/machines/{id}/isolate — isolates endpoint (Full or Selective).",
        reversible="yes",
        recovery_notes="Release via POST /api/machines/{id}/unisolate; check for in-progress action state.",
    ),
    "disable_gcp_sa_key": CatalogActionSpec(
        action_id="disable_gcp_sa_key",
        category="containment",
        provider="gcp_iam",
        target_type="gcp_sa_key",
        risk_tier="Medium",
        requires_human_approval=True,
        required_params=("service_account", "key_id"),
        description="GCP IAM serviceAccounts.keys.disable — disables a static GCP service-account key.",
        reversible="partial",
        recovery_notes="Do not re-enable compromised keys; generate and deploy a replacement key instead.",
    ),
    "disable_service_principal": CatalogActionSpec(
        action_id="disable_service_principal",
        category="containment",
        provider="microsoft_graph",
        target_type="service_principal",
        risk_tier="High",
        requires_human_approval=True,
        required_params=("service_principal_id",),
        description="PATCH /servicePrincipals/{id} {accountEnabled: false} — stops the app from signing in to this tenant.",
        reversible="yes",
        recovery_notes="Re-enable only after its credentials are rotated and the owners have confirmed the activity.",
    ),
    "disable_entra_user": CatalogActionSpec(
        action_id="disable_entra_user",
        category="eradication",
        provider="microsoft_graph",
        target_type="user",
        risk_tier="High",
        requires_human_approval=True,
        required_params=("user_id",),
        description="PATCH /users/{id} {accountEnabled: false} — human-approved eradication only.",
        reversible="yes",
        recovery_notes="Re-enable account only after password/MFA reset and compromise eradication.",
    ),
    "revoke_oauth_grants": CatalogActionSpec(
        action_id="revoke_oauth_grants",
        category="eradication",
        provider="microsoft_graph",
        target_type="oauth_grant",
        risk_tier="High",
        requires_human_approval=True,
        required_params=("grant_id",),
        description="DELETE /oauth2PermissionGrants/{id} — human-approved eradication only.",
        reversible="no",
        recovery_notes="Requires re-consent by admin or user; previous grant ID cannot be restored.",
    ),
    "rotate_app_secret": CatalogActionSpec(
        action_id="rotate_app_secret",
        category="eradication",
        provider="microsoft_graph",
        target_type="service_principal",
        risk_tier="High",
        requires_human_approval=True,
        required_params=("app_id", "key_id"),
        description="Creates a new application secret, stores it in Secret Manager, then removes the compromised one.",
        reversible="no",
        recovery_notes="Point the application at the new secret in Secret Manager; the old secret cannot be restored.",
    ),
    "block_ip_indicator": CatalogActionSpec(
        action_id="block_ip_indicator",
        category="containment",
        provider="microsoft_defender_endpoint",
        target_type="ip",
        risk_tier="Medium",
        requires_human_approval=True,
        required_params=("ip_address",),
        description="POST /api/indicators — blocks one public IP address on Defender-managed devices for 24 hours.",
        reversible="yes",
        recovery_notes="Expires after 24 hours; delete the indicator in Defender to unblock sooner.",
    ),
}
