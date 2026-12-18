"""Shared test helpers (test-only code; never imported by the application)."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.core.security import hash_password

ADMIN_PASSWORD = "AdminPass123!"
_ADMIN_HASH = hash_password(ADMIN_PASSWORD)


def make_config(**overrides: str) -> AppConfig:
    env = {
        "APP_ENV": "development",
        "APP_SESSION_SECRET": "k" * 48,
        "BOOTSTRAP_ADMIN_USER": "admin@local.invalid",
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": _ADMIN_HASH,
        "WEBHOOK_SHARED_SECRET": "sentinel-webhook-secret-token-value",
        "PIPELINE_EXECUTION": "inline",
        "VERTEX_AI_ENABLED": "false",
        # Most suites exercise the full pipeline on ingestion; on-demand behaviour is tested in test_v6_on_demand.
        "AUTO_INVESTIGATE": "true",
    }
    env.update(overrides)
    return AppConfig.from_env(env)


def sentinel_incident(client: TestClient, name: str, *, title: str = "Impossible travel for finance user",
                      severity: str = "Medium", created: str = "2026-12-01T10:00:00Z",
                      entities: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Ingest one Microsoft Sentinel incident through the authenticated webhook; returns the case."""
    payload = {"object": {
        "id": f"/subscriptions/x/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/ws-sec/providers/"
              f"Microsoft.SecurityInsights/incidents/{name}",
        "name": name, "etag": '"1"', "type": "Microsoft.SecurityInsights/Incidents",
        "properties": {"title": title, "description": "Test incident.", "severity": severity, "status": "New",
                       "createdTimeUtc": created, "lastModifiedTimeUtc": created, "providerName": "Azure Sentinel",
                       "additionalData": {"alertsCount": 1, "alertProductNames": ["Azure Sentinel"], "tactics": []},
                       "relatedEntities": entities if entities is not None else [
                           {"kind": "Account", "properties": {"accountName": "alice", "upnSuffix": "contoso.com",
                                                              "aadUserId": "aad-1"}}]}}}
    res = client.post("/api/v1/incidents/sentinel-webhook", json=payload,
                      headers={"X-Webhook-Secret": "sentinel-webhook-secret-token-value"})
    assert res.status_code == 201, res.text
    return res.json()["case"]


def login(client: TestClient, identifier: str = "admin@local.invalid", password: str = ADMIN_PASSWORD) -> str:
    res = client.post("/api/v1/auth/login", json={"identifier": identifier, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["csrf_token"]


def create_analyst(client: TestClient, csrf: str, username: str = "analyst1") -> None:
    res = client.post(
        "/api/v1/users",
        headers={"X-CSRF-Token": csrf},
        json={
            "username": username,
            "email": f"{username}@local.invalid",
            "password": "AnalystPass123!",
            "role": "analyst",
        },
    )
    assert res.status_code == 201, res.text


class FakeHttpResponse:
    def __init__(self, status_code: int, payload: Any = None, headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers = headers or {}
        self.text = str(self._payload)

    def json(self) -> Any:
        return self._payload
