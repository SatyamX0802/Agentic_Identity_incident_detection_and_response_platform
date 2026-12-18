"""Phase 5 tests kept in v6: SSRF protection, 429 retry, GCP adapter, isolated write adapter gates.

Sentinel polling / Graph incident tests were replaced by tests/test_v6_sentinel_adapter.py,
tests/test_v6_collector.py and tests/test_v6_pipeline_e2e.py (the Graph+ARM dual poll was removed).
"""

from __future__ import annotations

import unittest

import httpx

from app.config import AppConfig
from app.core.security import hash_password
from app.integrations.http_base import (
    ProviderIntegrationError,
    assert_allowed_provider_url,
    request_with_bounded_retry,
)


def _make_config(**overrides: str) -> AppConfig:
    env = {
        "APP_ENV": "development",
        "PIPELINE_EXECUTION": "inline",
        "AUTO_INVESTIGATE": "true",
        "VERTEX_AI_ENABLED": "false",
        "APP_SESSION_SECRET": "m" * 48,
        "BOOTSTRAP_ADMIN_USER": "admin@local.invalid",
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": hash_password("AdminPass123!"),
    }
    env.update(overrides)
    return AppConfig.from_env(env)


class TestPhase5ProviderIntegrations(unittest.TestCase):
    def test_ssrf_allowlist_blocks_metadata_and_untrusted_hosts(self) -> None:
        with self.assertRaises(ProviderIntegrationError):
            assert_allowed_provider_url("http://169.254.169.254/computeMetadata/v1/")
        with self.assertRaises(ProviderIntegrationError):
            assert_allowed_provider_url("https://evil.attacker.invalid/v1/incidents")
        # Verified official provider URL passes
        assert_allowed_provider_url("https://graph.microsoft.com/v1.0/security/incidents")

    def test_bounded_retry_recovers_from_429_throttling(self) -> None:
        attempts = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return httpx.Response(429, headers={"Retry-After": "0"})
            return httpx.Response(200, json={"ok": True})

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            resp = request_with_bounded_retry(
                client,
                "GET",
                "https://graph.microsoft.com/v1.0/security/incidents",
                backoff_seconds=0.01,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(attempts["n"], 2)


if __name__ == "__main__":
    unittest.main()
