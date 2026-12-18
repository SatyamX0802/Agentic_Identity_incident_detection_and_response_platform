"""Unit tests for Phase 0 configuration validation and secret redaction."""

from __future__ import annotations

import json
import unittest

from app.config import AppConfig, ConfigurationError


class TestAppConfig(unittest.TestCase):
    def _base_valid_env(self) -> dict[str, str]:
        return {
            "APP_ENV": "development",
            "APP_SESSION_SECRET": "a" * 40,
            "BOOTSTRAP_ADMIN_USER": "admin@local.invalid",
            "BOOTSTRAP_ADMIN_PASSWORD_HASH": "scrypt$placeholder_test_hash_value",
        }

    def test_valid_config_without_provider_credentials(self) -> None:
        cfg = AppConfig.from_env(self._base_valid_env())
        cfg.validate(require_auth_secrets=True)
        status = cfg.integration_config_status()
        self.assertEqual(status["microsoft_entra_graph"], "NOT CONFIGURED")
        self.assertEqual(status["microsoft_sentinel"], "NOT CONFIGURED")
        self.assertEqual(status["microsoft_defender_xdr"], "NOT CONFIGURED")

    def test_rejects_placeholder_session_secret_without_leaking_value(self) -> None:
        env = self._base_valid_env()
        secret_marker = "REPLACE_WITH_SENSITIVE_MARKER_1234567890"
        env["APP_SESSION_SECRET"] = secret_marker
        cfg = AppConfig.from_env(env)
        with self.assertRaises(ConfigurationError) as ctx:
            cfg.validate(require_auth_secrets=True)
        self.assertNotIn(secret_marker, str(ctx.exception))

    def test_production_requires_secure_cookie_and_no_local_snapshot(self) -> None:
        env = self._base_valid_env()
        env["APP_ENV"] = "production"
        env["COOKIE_SECURE"] = "false"
        env["LOCAL_SNAPSHOT_ENABLED"] = "true"
        cfg = AppConfig.from_env(env)
        with self.assertRaises(ConfigurationError) as ctx:
            cfg.validate(require_auth_secrets=True)
        self.assertIn("COOKIE_SECURE", str(ctx.exception))
        self.assertIn("LOCAL_SNAPSHOT_ENABLED", str(ctx.exception))

    def test_redacted_summary_never_exposes_secrets(self) -> None:
        env = self._base_valid_env()
        env["CLIENT_SECRET"] = "super-secret-client-value"
        env["DEFENDER_CLIENT_SECRET"] = "super-secret-defender-value"
        env["WEBHOOK_SHARED_SECRET"] = "super-secret-webhook-value"
        cfg = AppConfig.from_env(env)
        serialized = json.dumps(cfg.redacted_summary())
        for leaked in (
            env["APP_SESSION_SECRET"],
            env["BOOTSTRAP_ADMIN_PASSWORD_HASH"],
            env["CLIENT_SECRET"],
            env["DEFENDER_CLIENT_SECRET"],
            env["WEBHOOK_SHARED_SECRET"],
        ):
            self.assertNotIn(leaked, serialized)


if __name__ == "__main__":
    unittest.main()
