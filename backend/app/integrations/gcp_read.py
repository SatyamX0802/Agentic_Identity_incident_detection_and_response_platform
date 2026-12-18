"""Read-only Google Cloud security adapters (Cloud Audit Logs, IAM Policies, Service Account Keys).

Uses Cloud Run runtime service identity (Application Default Credentials) — zero static API keys.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import ProviderIntegrationError, request_with_bounded_retry


def _acquire_gcp_adc_token() -> str:
    try:
        import google.auth  # type: ignore[import-not-found]
        from google.auth.transport.requests import Request as GoogleAuthRequest  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ProviderIntegrationError("google-auth library is not installed in this environment.") from exc
    try:
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"])
        creds.refresh(GoogleAuthRequest())
        if not creds.token:
            raise ProviderIntegrationError("GCP ADC returned empty access token.")
        return str(creds.token)
    except ProviderIntegrationError:
        raise
    except Exception as exc:
        raise ProviderIntegrationError(f"GCP ADC unavailable: {type(exc).__name__}") from exc


class GCPSecurityReadAdapter:
    """Read-only GCP Cloud Audit Logs, IAM, and Service Account Keys adapter."""

    REQUIRED_PERMISSIONS = (
        "roles/logging.viewer (Cloud Audit Logs read-only)",
        "roles/iam.securityReviewer (IAM policies & service account keys read-only)",
    )

    def __init__(
        self,
        config: AppConfig,
        *,
        client: httpx.Client | None = None,
        token_provider: Any = None,
    ) -> None:
        self._config = config
        self._client = client
        self._token_provider = token_provider or _acquire_gcp_adc_token

    def is_configured(self) -> bool:
        return bool(self._config.gcp_project_name)

    def list_audit_logs(self, *, principal_email: str | None = None, page_size: int = 25) -> list[dict[str, Any]]:
        if not self.is_configured():
            raise ProviderIntegrationError("GCP_PROJECT_NAME is NOT CONFIGURED.")
        token = self._token_provider()
        log_filter = 'logName:"cloudaudit.googleapis.com"'
        if principal_email:
            safe_principal = principal_email.replace('"', "")
            log_filter += f' AND protoPayload.authenticationInfo.principalEmail="{safe_principal}"'

        client = self._client or httpx.Client(timeout=15.0)
        should_close = self._client is None
        try:
            resp = request_with_bounded_retry(
                client,
                "POST",
                "https://logging.googleapis.com/v2/entries:list",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json_body={
                    "resourceNames": [f"projects/{self._config.gcp_project_name}"],
                    "filter": log_filter,
                    "orderBy": "timestamp desc",
                    "pageSize": min(page_size, 50),
                },
            )
            return resp.json().get("entries", [])
        finally:
            if should_close:
                client.close()

    def list_service_account_keys(self, service_account_email: str) -> list[dict[str, Any]]:
        if not self.is_configured():
            raise ProviderIntegrationError("GCP_PROJECT_NAME is NOT CONFIGURED.")
        token = self._token_provider()
        url = (
            f"https://iam.googleapis.com/v1/projects/{self._config.gcp_project_name}"
            f"/serviceAccounts/{service_account_email}/keys"
        )
        client = self._client or httpx.Client(timeout=15.0)
        should_close = self._client is None
        try:
            resp = request_with_bounded_retry(
                client,
                "GET",
                url,
                headers={"Authorization": f"Bearer {token}"},
            )
            return resp.json().get("keys", [])
        finally:
            if should_close:
                client.close()
