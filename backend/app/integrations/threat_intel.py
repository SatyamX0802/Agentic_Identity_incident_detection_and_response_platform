"""Threat intelligence for public IP addresses: Google Threat Intelligence, AbuseIPDB, IPinfo Lite.

Verified against the providers' documentation (2026-12-15):
- GTI:       GET https://www.virustotal.com/api/v3/ip_addresses/{ip}; headers x-apikey, x-tool (needed for gti_assessment).
             Looked-up indicators are added to the GTI dataset, so callers send public addresses only.
- AbuseIPDB: GET https://api.abuseipdb.com/api/v2/check?ipAddress=&maxAgeInDays=; headers Key, Accept. 429 + Retry-After.
- IPinfo:    GET https://api.ipinfo.io/lite/{ip}?token=  (country and ASN only; no city or privacy data).
- GTI file:  GET https://www.virustotal.com/api/v3/files/{sha256|sha1}; hash lookup only, files are never uploaded.

Answers are cached in process memory; failures are not cached and raise ProviderIntegrationError.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_NOT_CONFIGURED,
    ProviderIntegrationError,
    request_with_bounded_retry,
)

ABUSEIPDB_MAX_AGE_DAYS = 90
HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class _TTLCache(dict):
    """(provider, ip) -> (expires_at, answer)."""

    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()


TI_CACHE = _TTLCache()


class ThreatIntelClient:
    def __init__(
        self,
        config: AppConfig,
        client: httpx.Client | None = None,
        ttl_seconds: int = 21600,
        retry_backoff_seconds: float = 0.5,
    ) -> None:
        self._config = config
        self._client = client
        self._ttl = ttl_seconds
        self._backoff = retry_backoff_seconds

    def _lookup(self, provider: str, ip: str, key: str, fetch: Callable[[httpx.Client], dict[str, Any]]) -> dict[str, Any]:
        if not key:
            raise ProviderIntegrationError(f"{provider} is NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED)
        now = time.monotonic()
        with TI_CACHE.lock:
            hit = TI_CACHE.get((provider, ip))
        if hit and hit[0] > now:
            return hit[1]
        client = self._client or httpx.Client(timeout=10.0)
        try:
            answer = fetch(client) | {"retrieved_at": datetime.now(UTC).isoformat()}
        finally:
            if self._client is None:
                client.close()
        with TI_CACHE.lock:
            TI_CACHE[(provider, ip)] = (now + self._ttl, answer)
        return answer

    def _get(self, client: httpx.Client, url: str, headers: dict[str, str], params: dict[str, str] | None = None) -> dict:
        return request_with_bounded_retry(
            client, "GET", url, headers=headers, params=params, backoff_seconds=self._backoff).json()

    def gti_ip(self, ip: str) -> dict[str, Any]:
        def fetch(client: httpx.Client) -> dict[str, Any]:
            body = self._get(client, f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip, safe='')}",
                             {"x-apikey": self._config.gti_api_key, "x-tool": "aiir-platform", "Accept": "application/json"})
            attrs = (body.get("data") or {}).get("attributes") or {}
            assessment = attrs.get("gti_assessment") or {}
            stats = attrs.get("last_analysis_stats") or {}
            return {
                "verdict": (assessment.get("verdict") or {}).get("value"),
                "severity": (assessment.get("severity") or {}).get("value"),
                "threat_score": (assessment.get("threat_score") or {}).get("value"),
                **{k: stats.get(k) for k in ("malicious", "suspicious", "harmless", "undetected")},
                **{k: attrs.get(k) for k in ("as_owner", "asn", "country", "last_analysis_date")},
            }

        return self._lookup("gti", ip, self._config.gti_api_key, fetch)

    def abuseipdb_ip(self, ip: str) -> dict[str, Any]:
        def fetch(client: httpx.Client) -> dict[str, Any]:
            data = self._get(client, "https://api.abuseipdb.com/api/v2/check",
                             {"Key": self._config.abuseipdb_api_key, "Accept": "application/json"},
                             {"ipAddress": ip, "maxAgeInDays": str(ABUSEIPDB_MAX_AGE_DAYS)}).get("data") or {}
            fields = {
                "abuse_confidence_score": "abuseConfidenceScore", "total_reports": "totalReports",
                "num_distinct_users": "numDistinctUsers", "last_reported_at": "lastReportedAt",
                "country_code": "countryCode", "isp": "isp", "domain": "domain", "usage_type": "usageType",
                "is_tor": "isTor", "is_whitelisted": "isWhitelisted",
            }
            return {ours: data.get(theirs) for ours, theirs in fields.items()} | {"max_age_days": ABUSEIPDB_MAX_AGE_DAYS}

        return self._lookup("abuseipdb", ip, self._config.abuseipdb_api_key, fetch)

    def ipinfo_ip(self, ip: str) -> dict[str, Any]:
        def fetch(client: httpx.Client) -> dict[str, Any]:
            body = self._get(client, f"https://api.ipinfo.io/lite/{quote(ip, safe='')}", {"Accept": "application/json"},
                             {"token": self._config.ipinfo_token})
            return {k: body.get(k) for k in ("asn", "as_name", "as_domain", "country_code", "country", "continent")}

        return self._lookup("ipinfo", ip, self._config.ipinfo_token, fetch)

    def gti_file(self, file_hash: str) -> dict[str, Any]:
        """File reputation by SHA-256 or SHA-1. Families come from the documented sandbox_verdicts.malware_names."""
        digest = (file_hash or "").strip().lower()
        if not HASH_RE.fullmatch(digest):
            raise ValueError("File hash must be a SHA-256 or SHA-1 hex digest.")

        def fetch(client: httpx.Client) -> dict[str, Any]:
            body = self._get(client, f"https://www.virustotal.com/api/v3/files/{digest}",
                             {"x-apikey": self._config.gti_api_key, "x-tool": "aiir-platform", "Accept": "application/json"})
            attrs = (body.get("data") or {}).get("attributes") or {}
            assessment = attrs.get("gti_assessment") or {}
            stats = attrs.get("last_analysis_stats") or {}
            families = {n for v in (attrs.get("sandbox_verdicts") or {}).values() for n in v.get("malware_names") or []}
            return {
                "hash": digest,
                "verdict": (assessment.get("verdict") or {}).get("value"),
                "severity": (assessment.get("severity") or {}).get("value"),
                "threat_score": (assessment.get("threat_score") or {}).get("value"),
                **{k: stats.get(k) for k in ("malicious", "suspicious", "harmless", "undetected")},
                **{k: attrs.get(k) for k in ("meaningful_name", "last_analysis_date", "first_submission_date")},
                "malware_names": sorted(families),
            }

        return self._lookup("gti_file", digest, self._config.gti_api_key, fetch)
