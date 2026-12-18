"""Configuration loader and startup validator for the AIIR Platform.

Design rules:
- Secrets are loaded strictly from environment variables (injected via Secret Manager in Cloud Run).
- Validation errors must NEVER echo or expose secret values.
- Missing provider credentials never block startup; each integration reports NOT CONFIGURED instead.
- Response is always live; the policy gate, approvals and the kill switch decide what runs.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

VALID_APP_ENVS = frozenset({"development", "staging", "production"})
PLACEHOLDER_PREFIXES = ("REPLACE_WITH_", "CHANGE_ME", "EXAMPLE_")
VALID_PIPELINE_EXECUTION = frozenset({"background", "inline"})
# Documented Microsoft Defender for Endpoint API hosts (global + regional).
ALLOWED_DEFENDER_API_HOSTS = frozenset(
    {
        "api.security.microsoft.com",
        "us.api.security.microsoft.com",
        "eu.api.security.microsoft.com",
        "uk.api.security.microsoft.com",
        "au.api.security.microsoft.com",
        "swa.api.security.microsoft.com",
        "ina.api.security.microsoft.com",
        "aea.api.security.microsoft.com",
        "api.securitycenter.microsoft.com",
    }
)
DEFAULT_VERTEX_AI_MODEL = "gemini-3.5-flash"


class ConfigurationError(ValueError):
    """Raised when required application configuration is missing or invalid."""


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"Invalid boolean configuration value: '{raw}'")


def _parse_int(raw: str | None, default: int, name: str, minimum: int = 1) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Configuration '{name}' must be an integer.") from exc
    if value < minimum:
        raise ConfigurationError(f"Configuration '{name}' must be >= {minimum}.")
    return value


def _first(source: Mapping[str, str], names: tuple[str, ...], default: str) -> str:
    """Return the first non-empty value among `names` (spec name first, legacy names after)."""
    for name in names:
        raw = source.get(name)
        if raw is not None and raw.strip():
            return raw.strip()
    return default


def _is_configured_secret(value: str | None) -> bool:
    if not value:
        return False
    stripped = value.strip()
    if not stripped:
        return False
    return not any(stripped.startswith(prefix) for prefix in PLACEHOLDER_PREFIXES)


@dataclass(frozen=True)
class AppConfig:
    """Validated runtime configuration for the AIIR Platform."""

    # Core application
    app_env: str = "development"
    log_level: str = "INFO"
    port: int = 8080
    cors_origins: tuple[str, ...] = ("http://localhost:5173",)

    # Local authentication
    app_session_secret: str = ""
    bootstrap_admin_user: str = ""
    bootstrap_admin_password_hash: str = ""
    session_ttl_seconds: int = 28800
    cookie_secure: bool = False
    login_rate_limit_per_minute: int = 10

    # Optional local snapshot (dev only)
    local_snapshot_enabled: bool = False
    local_snapshot_path: str = "data/snapshots/state.snapshot.json"

    # GCP & Vertex AI (spec names: GOOGLE_CLOUD_PROJECT / GOOGLE_CLOUD_LOCATION / VERTEX_AI_*)
    gcp_project_name: str = "poc-y-in2505067"
    gcp_region: str = "us-central1"
    vertex_ai_location: str = "us-central1"
    vertex_ai_model: str = DEFAULT_VERTEX_AI_MODEL
    vertex_ai_enabled: bool = True
    vertex_ai_timeout_seconds: int = 90
    vertex_ai_max_output_tokens: int = 32768

    # Incident pipeline
    pipeline_execution: str = "background"
    auto_investigate: bool = False  # investigations run on demand (incident opened / "Run investigation")

    # Sentinel ingestion
    sentinel_api_version: str = "2025-09-01"
    sentinel_poll_interval_seconds: int = 300
    sentinel_initial_lookback_hours: int = 720
    sentinel_max_incidents_per_sync: int = 50
    ueba_baseline_days: tuple[int, ...] = (30, 90)  # widened in order while the history is too thin
    ueba_min_signins: int = 10
    ueba_min_days: int = 3
    defender_api_base_url: str = "https://api.security.microsoft.com"

    # Microsoft Entra / Graph / Sentinel (read-only)
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    subscription_id: str = ""
    resource_group: str = ""
    workspace_id: str = ""
    workspace_name: str = ""

    # Microsoft Defender XDR / Defender for Endpoint
    defender_tenant_id: str = ""
    defender_client_id: str = ""
    defender_client_secret: str = ""

    # Separate write/executor identity
    executor_tenant_id: str = ""
    executor_client_id: str = ""
    executor_client_secret: str = ""
    executor_gcp_service_account: str = ""
    # Lets one service principal read and write; EXECUTOR_* then defaults to CLIENT_*.
    allow_shared_executor_identity: bool = False

    # Optional Sentinel Logic App webhook
    webhook_shared_secret: str = ""
    # Threat intelligence for public incident IPs (Secret Manager: GTI_API_KEY, ABUSEIPDB_API_KEY, IPINFO_TOKEN).
    gti_api_key: str = ""
    abuseipdb_api_key: str = ""
    ipinfo_token: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AppConfig:
        """Load configuration from environment variables (auto-loads local .env if present)."""
        if env is None:
            try:
                from pathlib import Path

                from dotenv import load_dotenv  # type: ignore[import-not-found]

                # Check current directory and project root (.env in aiir-platform)
                here = Path(__file__).resolve()
                candidate_paths = [
                    Path.cwd() / ".env",
                    here.parent.parent.parent / ".env",
                ]
                for cp in candidate_paths:
                    if cp.is_file():
                        load_dotenv(dotenv_path=cp, override=False)
                        break
                else:
                    load_dotenv(override=False)
            except ImportError:
                pass
        source = os.environ if env is None else env
        raw_origins = source.get("CORS_ORIGINS", "http://localhost:5173")
        origins = tuple(item.strip() for item in raw_origins.split(",") if item.strip())
        allow_shared = _parse_bool(source.get("ALLOW_SHARED_EXECUTOR_IDENTITY"), False)
        shared = {k: source.get(k, "").strip() for k in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET")} if allow_shared else {}

        return cls(
            app_env=source.get("APP_ENV", "development").strip().lower(),
            log_level=source.get("LOG_LEVEL", "INFO").strip().upper(),
            port=_parse_int(source.get("PORT"), 8080, "PORT", minimum=1),
            cors_origins=origins,
            app_session_secret=source.get("APP_SESSION_SECRET", "").strip(),
            bootstrap_admin_user=source.get("BOOTSTRAP_ADMIN_USER", "").strip(),
            bootstrap_admin_password_hash=source.get(
                "BOOTSTRAP_ADMIN_PASSWORD_HASH", ""
            ).strip(),
            session_ttl_seconds=_parse_int(
                source.get("SESSION_TTL_SECONDS"), 28800, "SESSION_TTL_SECONDS", minimum=300
            ),
            cookie_secure=_parse_bool(source.get("COOKIE_SECURE"), False),
            login_rate_limit_per_minute=_parse_int(
                source.get("LOGIN_RATE_LIMIT_PER_MINUTE"),
                10,
                "LOGIN_RATE_LIMIT_PER_MINUTE",
                minimum=1,
            ),
            local_snapshot_enabled=_parse_bool(source.get("LOCAL_SNAPSHOT_ENABLED"), False),
            local_snapshot_path=source.get(
                "LOCAL_SNAPSHOT_PATH", "data/snapshots/state.snapshot.json"
            ).strip(),
            gcp_project_name=_first(source, ("GOOGLE_CLOUD_PROJECT", "GCP_PROJECT_NAME"), "poc-y-in2505067"),
            gcp_region=source.get("GCP_REGION", "us-central1").strip(),
            vertex_ai_location=_first(
                source, ("GOOGLE_CLOUD_LOCATION", "VERTEX_AI_LOCATION"), "us-central1"
            ),
            vertex_ai_model=_first(source, ("VERTEX_AI_MODEL",), DEFAULT_VERTEX_AI_MODEL),
            vertex_ai_enabled=_parse_bool(source.get("VERTEX_AI_ENABLED"), True),
            vertex_ai_timeout_seconds=_parse_int(
                source.get("VERTEX_AI_TIMEOUT_SECONDS"), 90, "VERTEX_AI_TIMEOUT_SECONDS", minimum=5
            ),
            vertex_ai_max_output_tokens=_parse_int(
                source.get("VERTEX_AI_MAX_OUTPUT_TOKENS"), 32768, "VERTEX_AI_MAX_OUTPUT_TOKENS", minimum=1024
            ),
            pipeline_execution=source.get("PIPELINE_EXECUTION", "background").strip().lower(),
            auto_investigate=_parse_bool(source.get("AUTO_INVESTIGATE"), False),
            sentinel_api_version=_first(source, ("SENTINEL_API_VERSION",), "2025-09-01"),
            sentinel_poll_interval_seconds=_parse_int(
                source.get("SENTINEL_POLL_INTERVAL_SECONDS"), 300, "SENTINEL_POLL_INTERVAL_SECONDS", minimum=0
            ),
            sentinel_initial_lookback_hours=_parse_int(
                source.get("SENTINEL_INITIAL_LOOKBACK_HOURS"), 720, "SENTINEL_INITIAL_LOOKBACK_HOURS", minimum=1
            ),
            sentinel_max_incidents_per_sync=_parse_int(
                source.get("SENTINEL_MAX_INCIDENTS_PER_SYNC"), 50, "SENTINEL_MAX_INCIDENTS_PER_SYNC", minimum=1
            ),
            ueba_baseline_days=tuple(sorted(_parse_int(d, 0, "UEBA_BASELINE_DAYS")
                                            for d in (source.get("UEBA_BASELINE_DAYS") or "30,90").split(",") if d.strip())),
            ueba_min_signins=_parse_int(source.get("UEBA_MIN_SIGNINS"), 10, "UEBA_MIN_SIGNINS"),
            ueba_min_days=_parse_int(source.get("UEBA_MIN_DAYS"), 3, "UEBA_MIN_DAYS"),
            defender_api_base_url=_first(
                source, ("DEFENDER_API_BASE_URL",), "https://api.security.microsoft.com"
            ).rstrip("/"),
            tenant_id=source.get("TENANT_ID", "").strip(),
            client_id=source.get("CLIENT_ID", "").strip(),
            client_secret=source.get("CLIENT_SECRET", "").strip(),
            subscription_id=source.get("SUBSCRIPTION_ID", "").strip(),
            resource_group=source.get("RESOURCE_GROUP", "").strip(),
            workspace_id=source.get("WORKSPACE_ID", "").strip(),
            workspace_name=source.get("WORKSPACE_NAME", "").strip(),
            defender_tenant_id=source.get("DEFENDER_TENANT_ID", "").strip(),
            defender_client_id=source.get("DEFENDER_CLIENT_ID", "").strip(),
            defender_client_secret=source.get("DEFENDER_CLIENT_SECRET", "").strip(),
            executor_tenant_id=source.get("EXECUTOR_TENANT_ID", "").strip() or shared.get("TENANT_ID", ""),
            executor_client_id=source.get("EXECUTOR_CLIENT_ID", "").strip() or shared.get("CLIENT_ID", ""),
            executor_client_secret=source.get("EXECUTOR_CLIENT_SECRET", "").strip() or shared.get("CLIENT_SECRET", ""),
            allow_shared_executor_identity=allow_shared,
            executor_gcp_service_account=source.get("EXECUTOR_GCP_SERVICE_ACCOUNT", "").strip(),
            webhook_shared_secret=source.get("WEBHOOK_SHARED_SECRET", "").strip(),
            gti_api_key=source.get("GTI_API_KEY", "").strip(),
            abuseipdb_api_key=source.get("ABUSEIPDB_API_KEY", "").strip(),
            ipinfo_token=source.get("IPINFO_TOKEN", "").strip(),
        )

    def validate(self, *, require_auth_secrets: bool = True) -> None:
        """Validate configuration invariants without revealing secret values."""
        errors: list[str] = []

        if self.app_env not in VALID_APP_ENVS:
            errors.append(f"APP_ENV must be one of {sorted(VALID_APP_ENVS)}.")

        if (
            not self.allow_shared_executor_identity
            and self.executor_client_id in {self.client_id, self.defender_client_id} - {""}
        ):
            errors.append("EXECUTOR_CLIENT_ID must be a different app registration from CLIENT_ID and DEFENDER_CLIENT_ID, "
                "or set ALLOW_SHARED_EXECUTOR_IDENTITY=true.")

        if self.port > 65535:
            errors.append("PORT must be <= 65535.")

        if self.app_env == "production" and not self.cookie_secure:
            errors.append("COOKIE_SECURE must be true when APP_ENV is 'production'.")

        if self.app_env == "production" and self.local_snapshot_enabled:
            errors.append(
                "LOCAL_SNAPSHOT_ENABLED must be false in production (Cloud Run memory is ephemeral)."
            )

        if self.pipeline_execution not in VALID_PIPELINE_EXECUTION:
            errors.append(f"PIPELINE_EXECUTION must be one of {sorted(VALID_PIPELINE_EXECUTION)}.")

        if self.sentinel_poll_interval_seconds and self.sentinel_poll_interval_seconds < 60:
            errors.append("SENTINEL_POLL_INTERVAL_SECONDS must be 0 (disabled) or >= 60.")

        from urllib.parse import urlparse

        parsed = urlparse(self.defender_api_base_url)
        if parsed.scheme != "https" or (parsed.hostname or "") not in ALLOWED_DEFENDER_API_HOSTS:
            errors.append("DEFENDER_API_BASE_URL must be an https Microsoft Defender API host.")

        if require_auth_secrets:
            if not _is_configured_secret(self.app_session_secret):
                errors.append("APP_SESSION_SECRET must be set to a non-placeholder value.")
            elif len(self.app_session_secret) < 32:
                errors.append("APP_SESSION_SECRET must be at least 32 characters long.")

            if not self.bootstrap_admin_user:
                errors.append("BOOTSTRAP_ADMIN_USER must be configured.")

            if not _is_configured_secret(self.bootstrap_admin_password_hash):
                errors.append(
                    "BOOTSTRAP_ADMIN_PASSWORD_HASH must be set to a valid password hash."
                )

        if errors:
            raise ConfigurationError(" ".join(errors))

    def integration_config_status(self) -> dict[str, str]:
        """Return honest configuration-only status (never claims connectivity)."""
        entra_configured = all(
            _is_configured_secret(v)
            for v in (self.tenant_id, self.client_id, self.client_secret)
        )
        sentinel_configured = entra_configured and bool(
            self.subscription_id and self.resource_group and self.workspace_name
        )
        defender_configured = all(
            _is_configured_secret(v)
            for v in (
                self.defender_tenant_id,
                self.defender_client_id,
                self.defender_client_secret,
            )
        )
        executor_configured = all(
            _is_configured_secret(v)
            for v in (
                self.executor_tenant_id,
                self.executor_client_id,
                self.executor_client_secret,
            )
        )
        gcp_configured = bool(self.gcp_project_name and self.gcp_region)

        return {
            "microsoft_entra_graph": "CONFIGURED" if entra_configured else "NOT CONFIGURED",
            "microsoft_sentinel": "CONFIGURED" if sentinel_configured else "NOT CONFIGURED",
            "microsoft_defender_xdr": "CONFIGURED" if defender_configured else "NOT CONFIGURED",
            "separate_executor_identity": (
                "CONFIGURED" if executor_configured else "NOT CONFIGURED"
            ),
            "log_analytics": (
                "CONFIGURED" if entra_configured and bool(self.workspace_id) or sentinel_configured else "NOT CONFIGURED"
            ),
            "gcp_project": "CONFIGURED" if gcp_configured else "NOT CONFIGURED",
            "vertex_ai": (
                "CONFIGURED" if self.vertex_ai_enabled and gcp_configured else "NOT CONFIGURED"
            ),
            "sentinel_webhook": (
                "CONFIGURED"
                if _is_configured_secret(self.webhook_shared_secret)
                else "NOT CONFIGURED"
            ),
            **{
                key: "CONFIGURED" if _is_configured_secret(value) else "NOT CONFIGURED"
                for key, value in (("gti", self.gti_api_key), ("abuseipdb", self.abuseipdb_api_key),
                                   ("ipinfo", self.ipinfo_token))
            },
        }

    def redacted_summary(self) -> dict[str, object]:
        """Return a safe, secret-free diagnostic summary for logs and health checks."""
        return {
            "app_env": self.app_env,
            "gcp_project_name": self.gcp_project_name,
            "gcp_region": self.gcp_region,
            "vertex_ai_location": self.vertex_ai_location,
            "vertex_ai_model": self.vertex_ai_model,
            "vertex_ai_enabled": self.vertex_ai_enabled,
            "pipeline_execution": self.pipeline_execution,
            "auto_investigate": self.auto_investigate,
            "sentinel_api_version": self.sentinel_api_version,
            "local_snapshot_enabled": self.local_snapshot_enabled,
            "auth_secrets_configured": all(
                (
                    _is_configured_secret(self.app_session_secret),
                    bool(self.bootstrap_admin_user),
                    _is_configured_secret(self.bootstrap_admin_password_hash),
                )
            ),
            "integrations": self.integration_config_status(),
        }
