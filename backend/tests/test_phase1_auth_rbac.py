"""Phase 1 unit, API, RBAC, session, CSRF, rate-limit, and security tests."""

from __future__ import annotations

import json
import threading
import unittest
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.core.auth import SESSION_COOKIE_NAME, bootstrap_admin_if_empty
from app.core.security import hash_password, verify_password
from app.main import create_app
from app.repositories.memory import InMemoryStore


def _make_config(**overrides: str) -> AppConfig:
    admin_hash = hash_password("AdminPass123!")
    env = {
        "APP_ENV": "development",
        "PIPELINE_EXECUTION": "inline",
        "AUTO_INVESTIGATE": "true",
        "VERTEX_AI_ENABLED": "false",
        "APP_SESSION_SECRET": "s" * 48,
        "BOOTSTRAP_ADMIN_USER": "admin@local.invalid",
        "BOOTSTRAP_ADMIN_PASSWORD_HASH": admin_hash,
        "LOGIN_RATE_LIMIT_PER_MINUTE": "20",
    }
    env.update(overrides)
    return AppConfig.from_env(env)


class TestPhase1Foundation(unittest.TestCase):
    def setUp(self) -> None:
        self.config = _make_config()
        self.store = InMemoryStore()
        self.app = create_app(config=self.config, store=self.store)
        self.client = TestClient(self.app)

    def _login(self, identifier: str, password: str, client: TestClient | None = None):
        c = self.client if client is None else client
        return c.post("/api/v1/auth/login", json={"identifier": identifier, "password": password})

    def test_health_and_readiness_endpoints_and_security_headers(self) -> None:
        h = self.client.get("/healthz")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["status"], "ok")
        self.assertIn("X-Request-ID", h.headers)
        self.assertIn("X-Correlation-ID", h.headers)
        self.assertEqual(h.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(h.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", h.headers["Content-Security-Policy"])

        r = self.client.get("/readyz")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ready")
        self.assertEqual(body["storage_mode"], "in_memory_ephemeral")
        self.assertNotIn(self.config.app_session_secret, json.dumps(body))

    def test_bootstrap_admin_does_not_overwrite_existing_admin(self) -> None:
        self.assertEqual(self.store.users.count(), 1)
        original = self.store.users.get_by_identifier("admin@local.invalid")
        assert original is not None
        new_cfg = _make_config(BOOTSTRAP_ADMIN_PASSWORD_HASH=hash_password("DifferentPass999!"))
        created_again = bootstrap_admin_if_empty(self.store, new_cfg)
        self.assertFalse(created_again)
        still_same = self.store.users.get_by_identifier("admin@local.invalid")
        assert still_same is not None
        self.assertTrue(verify_password("AdminPass123!", still_same.password_hash))

    def test_unauthenticated_protected_endpoints_return_401(self) -> None:
        for path in (
            "/api/v1/auth/me",
            "/api/v1/users",
            "/api/v1/integrations/health",
            "/api/v1/audit",
        ):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 401, f"Expected 401 for {path}")

    def test_login_cookie_flags_tamper_rejection_and_logout(self) -> None:
        bad = self._login("admin@local.invalid", "WrongPassword!")
        self.assertEqual(bad.status_code, 401)

        ok = self._login("admin@local.invalid", "AdminPass123!")
        self.assertEqual(ok.status_code, 200)
        set_cookie = ok.headers.get("set-cookie", "").lower()
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=lax", set_cookie)
        csrf = ok.json()["csrf_token"]

        me = self.client.get("/api/v1/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["user"]["role"], "admin")

        # Tampered cookie must fail
        tampered_client = TestClient(self.app)
        tampered_client.cookies.set(SESSION_COOKIE_NAME, "fake_session.deadbeef")
        self.assertEqual(tampered_client.get("/api/v1/auth/me").status_code, 401)

        # Logout without CSRF fails
        self.assertEqual(self.client.post("/api/v1/auth/logout").status_code, 403)

        # Logout with CSRF succeeds and invalidates session
        out = self.client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
        self.assertEqual(out.status_code, 204)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    def test_expired_session_is_rejected(self) -> None:
        ok = self._login("admin@local.invalid", "AdminPass123!")
        self.assertEqual(ok.status_code, 200)
        # Force expiration on all active sessions
        with self.store.lock:
            for session in self.store.sessions._sessions.values():
                session.expires_at = datetime.now(UTC) - timedelta(seconds=5)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    def test_rbac_csrf_user_lifecycle_and_deactivation_invalidates_sessions(self) -> None:
        admin_login = self._login("admin", "AdminPass123!")
        self.assertEqual(admin_login.status_code, 200)
        admin_csrf = admin_login.json()["csrf_token"]
        admin_id = admin_login.json()["user"]["user_id"]

        # Missing CSRF rejected
        no_csrf = self.client.post(
            "/api/v1/users",
            json={
                "username": "analyst1",
                "email": "analyst1@local.invalid",
                "password": "AnalystPass123!",
                "role": "analyst",
            },
        )
        self.assertEqual(no_csrf.status_code, 403)

        # Create analyst with valid CSRF
        created = self.client.post(
            "/api/v1/users",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "username": "analyst1",
                "email": "analyst1@local.invalid",
                "password": "AnalystPass123!",
                "role": "analyst",
            },
        )
        self.assertEqual(created.status_code, 201)
        analyst_id = created.json()["user_id"]

        # Admin cannot deactivate or demote self
        self_deactivate = self.client.patch(
            f"/api/v1/users/{admin_id}",
            headers={"X-CSRF-Token": admin_csrf},
            json={"is_active": False},
        )
        self.assertEqual(self_deactivate.status_code, 400)

        # Analyst logs in via separate client
        analyst_client = TestClient(self.app)
        a_login = self._login("analyst1@local.invalid", "AnalystPass123!", client=analyst_client)
        self.assertEqual(a_login.status_code, 200)
        analyst_csrf = a_login.json()["csrf_token"]

        # Analyst permitted on /me and /integrations/health
        self.assertEqual(analyst_client.get("/api/v1/auth/me").status_code, 200)
        ih = analyst_client.get("/api/v1/integrations/health")
        self.assertEqual(ih.status_code, 200)
        statuses = {p["status"] for p in ih.json()["providers"]}
        self.assertNotIn("CONNECTED", statuses)

        # Analyst forbidden on admin-only routes
        self.assertEqual(analyst_client.get("/api/v1/users").status_code, 403)
        self.assertEqual(analyst_client.get("/api/v1/audit").status_code, 403)
        self.assertEqual(
            analyst_client.post(
                "/api/v1/users",
                headers={"X-CSRF-Token": analyst_csrf},
                json={
                    "username": "rogue",
                    "email": "rogue@local.invalid",
                    "password": "RoguePass123!",
                    "role": "admin",
                },
            ).status_code,
            403,
        )

        # Admin deactivates analyst -> analyst's active session is immediately invalidated
        deact = self.client.patch(
            f"/api/v1/users/{analyst_id}",
            headers={"X-CSRF-Token": admin_csrf},
            json={"is_active": False},
        )
        self.assertEqual(deact.status_code, 200)
        self.assertFalse(deact.json()["is_active"])
        self.assertEqual(analyst_client.get("/api/v1/auth/me").status_code, 401)
        self.assertEqual(
            self._login("analyst1", "AnalystPass123!", client=analyst_client).status_code,
            401,
        )

        # Admin can read append-only audit log and sees auth + denial events
        audit = self.client.get("/api/v1/audit")
        self.assertEqual(audit.status_code, 200)
        ops = {ev["operation"] for ev in audit.json()["items"]}
        self.assertIn("bootstrap_admin_initialized", ops)
        self.assertIn("user_created", ops)
        self.assertIn("authorization_denied", ops)
        self.assertIn("csrf_validation_failed", ops)

    def test_login_rate_limiting_enforced(self) -> None:
        tight_cfg = _make_config(LOGIN_RATE_LIMIT_PER_MINUTE="2")
        tight_app = create_app(config=tight_cfg, store=InMemoryStore())
        tight_client = TestClient(tight_app)

        r1 = self._login("admin@local.invalid", "wrong1", client=tight_client)
        r2 = self._login("admin@local.invalid", "wrong2", client=tight_client)
        r3 = self._login("admin@local.invalid", "wrong3", client=tight_client)
        self.assertEqual(r1.status_code, 401)
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r3.status_code, 429)

    def test_oversized_request_rejected_with_413(self) -> None:
        res = self.client.post(
            "/api/v1/auth/login",
            headers={"Content-Length": str(2_000_000), "Content-Type": "application/json"},
            content="{}",
        )
        self.assertEqual(res.status_code, 413)
        self.assertIn("maximum allowed size", res.json()["detail"])

    def test_thread_safe_concurrent_audit_writes(self) -> None:
        def worker(idx: int) -> None:
            for j in range(10):
                self.store.record_audit(
                    actor=f"worker-{idx}",
                    role="system",
                    operation="concurrency_test",
                    target=f"t-{idx}-{j}",
                    result="success",
                )

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        events, total = self.store.audit.list_recent(limit=100)
        # 50 worker events + 1 bootstrap_admin_initialized event
        self.assertEqual(total, 51)
        self.assertEqual(len(events), 51)


if __name__ == "__main__":
    unittest.main()
