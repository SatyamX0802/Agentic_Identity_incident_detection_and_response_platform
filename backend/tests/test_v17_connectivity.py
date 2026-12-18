"""v17: every configured integration is probed for real; status is CONNECTED only after a successful call."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.threat_intel import TI_CACHE
from app.repositories.memory import InMemoryStore
from app.services.integration_health import (
    PROBE_IP,
    build_integration_health,
    run_connectivity_checks,
)
from tests.helpers import make_config

KEYS = {"GTI_API_KEY": "gti-key-value-0123456789", "ABUSEIPDB_API_KEY": "abuse-key-value-0123456789",
        "IPINFO_TOKEN": "ipinfo-token-0123456789", "EXECUTOR_TENANT_ID": "t", "EXECUTOR_CLIENT_ID": "w",
        "EXECUTOR_CLIENT_SECRET": "s"}


class TestProbes(unittest.TestCase):
    def run_checks(self, status: dict[str, int]) -> dict[str, str]:
        TI_CACHE.clear()
        TOKEN_CACHE.clear()
        self.calls: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            self.calls.append(f"{req.url.host}{req.url.path}")
            code = status.get(req.url.host, 200)
            if req.url.host == "login.microsoftonline.com":
                return httpx.Response(code, json={"access_token": "t", "expires_in": 3600} if code == 200 else {"error": "invalid_client"})
            return httpx.Response(code, json={"data": {}} if code == 200 else {"error": "x"})
        store = InMemoryStore()
        run_connectivity_checks(make_config(**KEYS), store, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
        return {p.key: p.status for p in build_integration_health(make_config(**KEYS), store).providers}

    def test_successful_calls_make_threat_intel_and_executor_connected(self) -> None:
        status = self.run_checks({})
        self.assertEqual({k: status[k] for k in ("gti", "abuseipdb", "ipinfo", "separate_executor_identity")},
                         dict.fromkeys(("gti", "abuseipdb", "ipinfo", "separate_executor_identity"), "CONNECTED"))
        self.assertIn(f"www.virustotal.com/api/v3/ip_addresses/{PROBE_IP}", self.calls)
        self.assertIn(f"api.ipinfo.io/lite/{PROBE_IP}", self.calls)

    def test_rejected_key_is_an_error_not_connected(self) -> None:
        status = self.run_checks({"api.abuseipdb.com": 401, "login.microsoftonline.com": 401})
        self.assertEqual((status["abuseipdb"], status["separate_executor_identity"]), ("ERROR", "ERROR"))
        self.assertEqual(status["gti"], "CONNECTED")

    def test_missing_key_stays_not_configured(self) -> None:
        store = InMemoryStore()
        run_connectivity_checks(make_config(), store, http_client=httpx.Client(transport=httpx.MockTransport(
            lambda req: httpx.Response(500))))
        status = {p.key: p.status for p in build_integration_health(make_config(), store).providers}
        self.assertEqual(status["gti"], "NOT CONFIGURED")
