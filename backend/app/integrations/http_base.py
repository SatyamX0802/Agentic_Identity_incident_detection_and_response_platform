"""Shared HTTPX transport helpers for provider adapters.

- SSRF guard: outbound calls only to an allow-list of documented provider hosts over HTTPS.
- Bounded retry with backoff for 429 / 5xx (honours numeric Retry-After, capped).
- Every failure is raised as `ProviderIntegrationError` with a stable `category` so the UI can show the
  actual failure class (auth failure, insufficient permissions, not found, rate limited, unavailable …).
- Workload identity federation: when a client secret is set to `FEDERATED_CREDENTIAL`, the Cloud Run identity
  signs in to Entra with a Google-issued token and no stored secret.
- Entra client-credential tokens are cached in-process until shortly before expiry.

HTTPX is only the transport. It is never used as, or in place of, the AI investigation engine.
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

ALLOWED_PROVIDER_HOSTS: frozenset[str] = frozenset(
    {
        "login.microsoftonline.com",
        "graph.microsoft.com",
        "www.virustotal.com",
        "api.abuseipdb.com",
        "api.ipinfo.io",
        "api.loganalytics.io",
        "api.loganalytics.azure.com",
        "management.azure.com",
        "api.security.microsoft.com",
        "us.api.security.microsoft.com",
        "eu.api.security.microsoft.com",
        "uk.api.security.microsoft.com",
        "au.api.security.microsoft.com",
        "swa.api.security.microsoft.com",
        "ina.api.security.microsoft.com",
        "aea.api.security.microsoft.com",
        "api.securitycenter.microsoft.com",
        "logging.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "iam.googleapis.com",
        "secretmanager.googleapis.com",
    }
)

# Category vocabulary shared with the UI and docs.
CATEGORY_NOT_CONFIGURED = "not_configured"
CATEGORY_AUTH_FAILURE = "auth_failure"
CATEGORY_PERMISSION = "insufficient_permissions"
CATEGORY_NOT_FOUND = "not_found"
CATEGORY_RATE_LIMITED = "rate_limited"
CATEGORY_UNAVAILABLE = "provider_unavailable"
CATEGORY_BAD_REQUEST = "bad_request"
CATEGORY_TRANSPORT = "transport_error"
CATEGORY_BLOCKED = "blocked_destination"


# Set CLIENT_SECRET (or DEFENDER_/EXECUTOR_CLIENT_SECRET) to this value to use workload identity federation.
FEDERATED_CREDENTIAL = "workload-identity-federation"


class ProviderIntegrationError(RuntimeError):
    """Raised when an external security provider call fails, is throttled or is not configured."""

    def __init__(self, message: str, *, status_code: int | None = None, category: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.category = category or category_for_status(status_code)


def category_for_status(status_code: int | None) -> str:
    if status_code is None:
        return CATEGORY_TRANSPORT
    if status_code == 401:
        return CATEGORY_AUTH_FAILURE
    if status_code == 403:
        return CATEGORY_PERMISSION
    if status_code == 404:
        return CATEGORY_NOT_FOUND
    if status_code == 429:
        return CATEGORY_RATE_LIMITED
    if status_code >= 500:
        return CATEGORY_UNAVAILABLE
    return CATEGORY_BAD_REQUEST


def assert_allowed_provider_url(url: str) -> None:
    """Prevent SSRF by restricting outbound adapter calls to verified HTTPS provider hosts."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ProviderIntegrationError("Outbound provider requests must use HTTPS.", category=CATEGORY_BLOCKED)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_PROVIDER_HOSTS:
        raise ProviderIntegrationError(
            f"Blocked outbound request to non-allowlisted host '{host}' (SSRF protection).",
            category=CATEGORY_BLOCKED,
        )


def request_with_bounded_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
) -> httpx.Response:
    """Execute an SSRF-guarded HTTPS request with bounded retry on 429 / 5xx throttling."""
    assert_allowed_provider_url(url)
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        try:
            resp = client.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=json_body,
                data=data,
            )
            if resp.status_code in {429, 500, 502, 503, 504} and attempt < max_retries:
                retry_after = resp.headers.get("Retry-After")
                delay = (
                    min(float(retry_after), 5.0)
                    if retry_after and retry_after.isdigit()
                    else backoff_seconds * (2**attempt)
                )
                if delay > 0:
                    time.sleep(delay)
                continue
            if resp.status_code >= 400:
                raise ProviderIntegrationError(
                    f"Provider returned HTTP {resp.status_code} for {method} {urlparse(url).path}",
                    status_code=resp.status_code,
                )
            return resp
        except ProviderIntegrationError:
            raise
        except httpx.TimeoutException as exc:
            last_exc = exc
            if attempt < max_retries:
                if backoff_seconds > 0:
                    time.sleep(backoff_seconds * (2**attempt))
                continue
            raise ProviderIntegrationError(
                "Provider request timed out.", category=CATEGORY_UNAVAILABLE
            ) from exc
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < max_retries:
                if backoff_seconds > 0:
                    time.sleep(backoff_seconds * (2**attempt))
                continue
            raise ProviderIntegrationError(
                f"Provider transport error ({type(exc).__name__})", category=CATEGORY_TRANSPORT
            ) from exc

    raise ProviderIntegrationError(f"Provider request failed: {type(last_exc).__name__}")


class EntraTokenCache:
    """Process-local cache of client-credential access tokens keyed by (tenant, client, scope)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[tuple[str, str, str], tuple[str, float]] = {}

    def get(self, key: tuple[str, str, str]) -> str | None:
        with self._lock:
            item = self._tokens.get(key)
            if item and item[1] > time.monotonic():
                return item[0]
            return None

    def put(self, key: tuple[str, str, str], token: str, expires_in: int) -> None:
        with self._lock:
            # Refresh 5 minutes early; never cache for less than 60 seconds.
            ttl = max(60, int(expires_in) - 300)
            self._tokens[key] = (token, time.monotonic() + ttl)

    def clear(self) -> None:
        with self._lock:
            self._tokens.clear()

    def discard(self, key: tuple[str, str, str]) -> None:
        with self._lock:
            self._tokens.pop(key, None)


TOKEN_CACHE = EntraTokenCache()


def token_roles(access_token: str) -> set[str] | None:
    """Application permissions in a client-credentials token (`roles` claim); None when the token is not readable."""
    try:
        payload = access_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error):
        return None
    return set(claims.get("roles") or []) if isinstance(claims, dict) else None


def fetch_google_assertion() -> str:
    """Google-signed identity token of the runtime service account, trusted by an Entra federated credential."""
    from google.auth import exceptions
    from google.auth.transport.requests import Request
    from google.oauth2 import id_token

    try:
        return str(id_token.fetch_id_token(Request(), "api://AzureADTokenExchange"))
    except exceptions.GoogleAuthError as exc:
        raise ProviderIntegrationError(
            "No Google identity token is available for workload identity federation.", category=CATEGORY_AUTH_FAILURE
        ) from exc


def acquire_entra_token(
    client: httpx.Client,
    *,
    tenant_id: str,
    client_id: str,
    client_secret: str,
    scope: str,
    use_cache: bool = True,
    backoff_seconds: float = 0.25,
) -> str:
    """OAuth2 client-credentials token from Microsoft Entra ID (v2 endpoint)."""
    key = (tenant_id, client_id, scope)
    if use_cache:
        cached = TOKEN_CACHE.get(key)
        if cached:
            return cached
    credential = (
        {
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": fetch_google_assertion(),
        }
        if client_secret == FEDERATED_CREDENTIAL
        else {"client_secret": client_secret}
    )
    try:
        resp = request_with_bounded_retry(
            client,
            "POST",
            f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "scope": scope,
                **credential,
            },
            backoff_seconds=backoff_seconds,
        )
    except ProviderIntegrationError as exc:
        if exc.status_code in {400, 401}:
            # invalid_client / invalid_grant / unauthorized_client are returned as 400 or 401.
            raise ProviderIntegrationError(
                "Microsoft Entra token request was rejected (check tenant ID, client ID and secret).",
                status_code=exc.status_code,
                category=CATEGORY_AUTH_FAILURE,
            ) from exc
        raise
    body = resp.json()
    token = body.get("access_token")
    if not token:
        raise ProviderIntegrationError(
            "Entra token response did not include access_token.", category=CATEGORY_AUTH_FAILURE
        )
    if use_cache:
        TOKEN_CACHE.put(key, str(token), int(body.get("expires_in", 3600)))
    return str(token)
