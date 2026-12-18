"""Honest integration status.

Status rules (never inferred from environment variables alone):
- NOT CONFIGURED: required settings are missing.
- NOT VERIFIED:   settings present, but no real call has been made in this process yet.
- CONNECTED:      the most recent real call to this provider succeeded.
- ERROR:          the most recent real call failed (auth, permission, not found, rate limit, bad request…).
- UNAVAILABLE:    the most recent real call failed with a timeout / 5xx / transport failure.
Runtime state lives in process memory and is reset on restart.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel

from app.config import AppConfig
from app.integrations.gcp_read import GCPSecurityReadAdapter
from app.integrations.http_base import ProviderIntegrationError, acquire_entra_token
from app.integrations.ms_read import MicrosoftDefenderReadAdapter, MicrosoftGraphReadAdapter
from app.integrations.sentinel import SentinelClient
from app.integrations.threat_intel import ThreatIntelClient
from app.models.schemas import IntegrationHealthItem, IntegrationHealthResponse
from app.repositories.memory import InMemoryStore
from app.services.vertex_ai import VertexAIError, VertexAIService

PROVIDERS: list[tuple[str, str, str]] = [
    ("microsoft_sentinel", "Microsoft Sentinel — incidents (ARM API)", "Incident ingestion. Read-only (Microsoft Sentinel Reader)."),
    ("log_analytics", "Microsoft Sentinel — Log Analytics (KQL evidence)", "Entity-scoped sign-in and audit evidence (Log Analytics Reader)."),
    ("microsoft_entra_graph", "Microsoft Entra ID / Graph (read-only)", "User profile context (User.Read.All)."),
    ("microsoft_defender_xdr", "Microsoft Defender for Endpoint (read-only)", "Machine profile by computerDnsName (Machine.Read.All)."),
    ("gcp", "Google Cloud — Audit Logs / IAM (read-only)", "Service-account evidence via Cloud Run identity (ADC)."),
    ("vertex_ai", "Google Vertex AI (Gemini)", "LLM investigation and report generation via Cloud Run identity (ADC)."),
    ("separate_executor_identity", "Write / executor identity", "Runs approved and automatic responses (token sign-in checked)."),
    ("sentinel_webhook", "Sentinel Logic App webhook", "Authenticated push ingestion (X-Webhook-Secret)."),
    ("gti", "Google Threat Intelligence", "Reputation of public incident IP addresses (GTI_API_KEY)."),
    ("abuseipdb", "AbuseIPDB", "Abuse reports for public incident IP addresses (ABUSEIPDB_API_KEY)."),
    ("ipinfo", "IPinfo Lite", "Country and network owner of public incident IP addresses (IPINFO_TOKEN)."),
]
_CONFIG_KEY = {
    "microsoft_sentinel": "microsoft_sentinel",
    "log_analytics": "log_analytics",
    "microsoft_entra_graph": "microsoft_entra_graph",
    "microsoft_defender_xdr": "microsoft_defender_xdr",
    "gcp": "gcp_project",
    "vertex_ai": "vertex_ai",
    "separate_executor_identity": "separate_executor_identity",
    "sentinel_webhook": "sentinel_webhook",
    "gti": "gti",
    "abuseipdb": "abuseipdb",
    "ipinfo": "ipinfo",
}


def _iso(value: Any) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else value


def build_integration_health(config: AppConfig, store: InMemoryStore) -> IntegrationHealthResponse:
    cfg = config.integration_config_status()
    items: list[IntegrationHealthItem] = []
    for key, label, note in PROVIDERS:
        configured = cfg.get(_CONFIG_KEY[key]) == "CONFIGURED"
        rt = store.integration_runtime.get(key)
        status = rt.get("status", "NOT VERIFIED") if configured else "NOT CONFIGURED"
        items.append(
            IntegrationHealthItem(
                key=key,
                provider=label,
                status=status,
                mode_note=note,
                last_checked_at=rt.get("last_checked_at"),
                last_success_at=rt.get("last_success_at"),
                last_error=rt.get("last_error") if configured else None,
                last_error_category=rt.get("last_error_category") if configured else None,
            )
        )
    s = store.sentinel_sync
    return IntegrationHealthResponse(
        vertex_ai_model=config.vertex_ai_model,
        vertex_ai_location=config.vertex_ai_location,
        gcp_project=config.gcp_project_name,
        pipeline_execution=config.pipeline_execution,
        providers=items,
        sentinel_sync={
            "last_attempt_at": _iso(s.last_attempt_at),
            "last_success_at": _iso(s.last_success_at),
            "last_result": s.last_result,
            "last_error": s.last_error,
            "last_error_category": s.last_error_category,
            "cursor_last_modified_utc": s.cursor_last_modified_utc,
            "last_counts": s.last_counts,
            "in_progress": s.in_progress,
            "poll_interval_seconds": config.sentinel_poll_interval_seconds,
        },
    )


# A well-known public address (Google Public DNS) used only to prove each threat-intel key works.
PROBE_IP = "8.8.8.8"


class _Ping(BaseModel):
    ok: bool


def run_connectivity_checks(
    config: AppConfig,
    store: InMemoryStore,
    *,
    http_client: Any = None,
    vertex_service: VertexAIService | None = None,
) -> list[dict[str, Any]]:
    """Admin-triggered read-only probes. Each result is recorded in the runtime registry."""
    results: list[dict[str, Any]] = []
    checked_at = datetime.now(UTC).isoformat()
    sentinel = SentinelClient(config, client=http_client)
    graph = MicrosoftGraphReadAdapter(config, client=http_client)
    defender = MicrosoftDefenderReadAdapter(config, client=http_client)
    gcp = GCPSecurityReadAdapter(config, client=http_client)

    def probe(key: str, configured: bool, fn) -> None:
        if not configured:
            results.append({"key": key, "status": "NOT CONFIGURED", "checked_at": checked_at})
            return
        try:
            fn()
            store.integration_runtime.record_success(key, "connectivity check")
            results.append({"key": key, "status": "CONNECTED", "checked_at": checked_at})
        except ProviderIntegrationError as exc:
            store.integration_runtime.record_failure(key, exc.category, str(exc))
            results.append({"key": key, "status": store.integration_runtime.get(key)["status"],
                            "category": exc.category, "error": str(exc)[:300], "checked_at": checked_at})
        except VertexAIError as exc:
            if exc.category == "vertex_ai_disabled":
                results.append({"key": key, "status": "NOT CONFIGURED", "checked_at": checked_at})
                return
            store.integration_runtime.record_failure(key, exc.category, exc.message)
            results.append({"key": key, "status": store.integration_runtime.get(key)["status"],
                            "category": exc.category, "error": exc.message[:300], "checked_at": checked_at})
        except Exception as exc:  # noqa: BLE001
            store.integration_runtime.record_failure(key, "unknown_error", type(exc).__name__)
            results.append({"key": key, "status": "ERROR", "category": "unknown_error",
                            "error": type(exc).__name__, "checked_at": checked_at})

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    probe("microsoft_sentinel", sentinel.arm_configured(), sentinel.probe)
    probe("log_analytics", sentinel.log_analytics_configured(),
          lambda: sentinel.run_query("connectivity_probe", start=now, end=now))
    probe("microsoft_entra_graph", graph.is_configured(), graph.probe)
    probe("microsoft_defender_xdr", defender.is_configured(), defender.probe)
    probe("gcp", gcp.is_configured(), lambda: gcp.list_audit_logs(page_size=1))
    intel = ThreatIntelClient(config, client=http_client)
    probe("gti", bool(config.gti_api_key), lambda: intel.gti_ip(PROBE_IP))
    probe("abuseipdb", bool(config.abuseipdb_api_key), lambda: intel.abuseipdb_ip(PROBE_IP))
    probe("ipinfo", bool(config.ipinfo_token), lambda: intel.ipinfo_ip(PROBE_IP))
    c = config
    probe("separate_executor_identity", bool(c.executor_tenant_id and c.executor_client_id and c.executor_client_secret),
          lambda: acquire_entra_token(http_client or httpx.Client(timeout=15.0), tenant_id=c.executor_tenant_id,
                                      client_id=c.executor_client_id, client_secret=c.executor_client_secret,
                                      scope="https://graph.microsoft.com/.default", use_cache=False))
    svc = vertex_service or VertexAIService(config)
    probe("vertex_ai", svc.enabled(), lambda: svc.generate_json(
        system_instruction="Return {\"ok\": true}.", prompt="Connectivity check.", response_schema=_Ping))
    return results
