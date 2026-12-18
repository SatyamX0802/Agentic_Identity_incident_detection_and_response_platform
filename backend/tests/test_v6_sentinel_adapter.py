"""V6: Microsoft Sentinel ARM + Log Analytics adapter, normalization and KQL safety (mocked transport).

These are MOCKED tests. They verify request construction, pagination, error categorisation and
normalization against the documented API shapes. They are NOT live tenant tests.
"""

from __future__ import annotations

import json
import unittest
from urllib.parse import parse_qs, urlparse

import httpx

from app.integrations.http_base import TOKEN_CACHE, ProviderIntegrationError
from app.integrations.sentinel import KqlParameterError, SentinelClient, build_kql
from app.services.sentinel_ingest import normalize_sentinel_incident
from tests.helpers import make_config

SENTINEL_ENV = {
    "TENANT_ID": "11111111-1111-1111-1111-111111111111",
    "CLIENT_ID": "22222222-2222-2222-2222-222222222222",
    "CLIENT_SECRET": "test-client-secret-value",
    "SUBSCRIPTION_ID": "33333333-3333-3333-3333-333333333333",
    "RESOURCE_GROUP": "rg-sec",
    "WORKSPACE_NAME": "ws-sec",
    "WORKSPACE_ID": "44444444-4444-4444-4444-444444444444",
}

ARM_INCIDENT = {
    "id": "/subscriptions/x/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/ws-sec/providers/Microsoft.SecurityInsights/incidents/73e01a99-5cd7-4139-a149-9f2736ff2ab5",
    "name": "73e01a99-5cd7-4139-a149-9f2736ff2ab5",
    "etag": '"0300bf09-0000-0000-0000-5c37296e0000"',
    "type": "Microsoft.SecurityInsights/Incidents",
    "properties": {
        "title": "Impossible travel for finance user",
        "description": "Sign-in from two countries within 10 minutes.",
        "severity": "Informational",
        "status": "New",
        "incidentNumber": 3177,
        "incidentUrl": "https://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident/x",
        "createdTimeUtc": "2026-12-01T10:00:00Z",
        "lastModifiedTimeUtc": "2026-12-01T10:05:00Z",
        "firstActivityTimeUtc": "2026-12-01T09:40:00Z",
        "lastActivityTimeUtc": "2026-12-01T09:55:00Z",
        "providerName": "Azure Sentinel",
        "providerIncidentId": "3177",
        "additionalData": {"alertsCount": 1, "alertProductNames": ["Azure Sentinel"], "tactics": ["InitialAccess"]},
        "labels": [],
    },
}

ENTITIES = {
    "entities": [
        {"kind": "Account", "properties": {"accountName": "alice", "upnSuffix": "contoso.com", "aadUserId": "aad-1", "friendlyName": "alice"}},
        {"kind": "Ip", "properties": {"address": "203.0.113.10", "friendlyName": "203.0.113.10", "location": {"countryCode": "NL", "city": "Amsterdam"}}},
        {"kind": "Host", "properties": {"hostName": "LAPTOP-FIN-09", "dnsDomain": "corp.contoso.com", "friendlyName": "LAPTOP-FIN-09"}},
        {"kind": "Url", "properties": {"url": "https://example.invalid/x"}},
    ],
    "metaData": [{"entityKind": "Account", "count": 1}],
}


class Recorder:
    def __init__(self, routes):
        self.routes = routes
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        for matcher, responder in self.routes:
            if matcher(request):
                return responder(request)
        return httpx.Response(599, json={"error": "unrouted"})


def _token(_req: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})


def _is_token(r: httpx.Request) -> bool:
    return r.url.host == "login.microsoftonline.com"


def _client(routes) -> tuple[SentinelClient, Recorder]:
    TOKEN_CACHE.clear()
    rec = Recorder([(_is_token, _token), *routes])
    http = httpx.Client(transport=httpx.MockTransport(rec))
    cfg = make_config(**SENTINEL_ENV)
    return SentinelClient(cfg, client=http, retry_backoff_seconds=0.0), rec


class TestSentinelListIncidents(unittest.TestCase):
    def test_paginates_with_next_link_and_uses_configured_api_version(self) -> None:
        page2 = {"value": [dict(ARM_INCIDENT, name="second")]}

        def first(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"value": [ARM_INCIDENT], "nextLink": "https://management.azure.com/next?page=2"},
            )

        client, rec = _client(
            [
                (lambda r: r.url.path.endswith("/next"), lambda r: httpx.Response(200, json=page2)),
                (lambda r: r.url.path.endswith("/incidents"), first),
            ]
        )
        result = client.list_incidents(modified_since="2026-12-01T00:00:00Z", max_items=50)
        self.assertEqual([i["name"] for i in result.items], [ARM_INCIDENT["name"], "second"])
        self.assertFalse(result.partial)
        list_call = next(c for c in rec.calls if c.url.path.endswith("/incidents"))
        qs = parse_qs(urlparse(str(list_call.url)).query)
        self.assertEqual(qs["api-version"], ["2025-09-01"])
        self.assertIn("properties/lastModifiedTimeUtc ge 2026-12-01T00:00:00Z", qs["$filter"][0])
        self.assertIn("/workspaces/ws-sec/providers/Microsoft.SecurityInsights/incidents", list_call.url.path)

    def test_falls_back_to_unfiltered_listing_when_filter_is_rejected(self) -> None:
        def incidents(req: httpx.Request) -> httpx.Response:
            if "$filter" in str(req.url) or "%24filter" in str(req.url):
                return httpx.Response(400, json={"error": {"code": "BadRequest"}})
            return httpx.Response(200, json={"value": [ARM_INCIDENT]})

        client, _ = _client([(lambda r: r.url.path.endswith("/incidents"), incidents)])
        result = client.list_incidents(modified_since="2026-12-01T00:00:00Z", max_items=10)
        self.assertEqual(len(result.items), 1)
        self.assertTrue(result.filter_fallback_used)

    def test_client_side_cursor_filter_applies_after_fallback(self) -> None:
        old = json.loads(json.dumps(ARM_INCIDENT))
        old["name"] = "old"
        old["properties"]["lastModifiedTimeUtc"] = "2026-11-01T00:00:00Z"

        def incidents(req: httpx.Request) -> httpx.Response:
            if "filter" in str(req.url):
                return httpx.Response(400, json={})
            return httpx.Response(200, json={"value": [ARM_INCIDENT, old]})

        client, _ = _client([(lambda r: r.url.path.endswith("/incidents"), incidents)])
        result = client.list_incidents(modified_since="2026-12-01T00:00:00Z", max_items=10)
        self.assertEqual([i["name"] for i in result.items], [ARM_INCIDENT["name"]])

    def test_max_items_marks_partial(self) -> None:
        many = {"value": [dict(ARM_INCIDENT, name=f"n{i}") for i in range(5)], "nextLink": "https://management.azure.com/next"}
        client, _ = _client([(lambda r: True and not _is_token(r), lambda r: httpx.Response(200, json=many))])
        result = client.list_incidents(modified_since=None, max_items=3)
        self.assertEqual(len(result.items), 3)
        self.assertTrue(result.partial)


class TestSentinelErrorCategories(unittest.TestCase):
    def _category_for(self, status: int) -> str:
        client, _ = _client([(lambda r: r.url.path.endswith("/incidents"), lambda r: httpx.Response(status, json={}))])
        with self.assertRaises(ProviderIntegrationError) as ctx:
            client.list_incidents(modified_since=None, max_items=5)
        return ctx.exception.category

    def test_401_is_auth_failure(self) -> None:
        self.assertEqual(self._category_for(401), "auth_failure")

    def test_403_is_insufficient_permissions(self) -> None:
        self.assertEqual(self._category_for(403), "insufficient_permissions")

    def test_404_is_workspace_not_found(self) -> None:
        self.assertEqual(self._category_for(404), "workspace_not_found")

    def test_429_after_retries_is_rate_limited(self) -> None:
        self.assertEqual(self._category_for(429), "rate_limited")

    def test_503_after_retries_is_provider_unavailable(self) -> None:
        self.assertEqual(self._category_for(503), "provider_unavailable")

    def test_token_failure_is_auth_failure(self) -> None:
        TOKEN_CACHE.clear()
        rec = Recorder([(_is_token, lambda r: httpx.Response(401, json={"error": "invalid_client"}))])
        http = httpx.Client(transport=httpx.MockTransport(rec))
        client = SentinelClient(make_config(**SENTINEL_ENV), client=http, retry_backoff_seconds=0.0)
        with self.assertRaises(ProviderIntegrationError) as ctx:
            client.list_incidents(modified_since=None, max_items=5)
        self.assertEqual(ctx.exception.category, "auth_failure")

    def test_not_configured(self) -> None:
        client = SentinelClient(make_config(), client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
        self.assertFalse(client.arm_configured())
        with self.assertRaises(ProviderIntegrationError) as ctx:
            client.list_incidents(modified_since=None, max_items=5)
        self.assertEqual(ctx.exception.category, "not_configured")


class TestSentinelEntitiesAndAlerts(unittest.TestCase):
    def test_list_entities_posts_to_incident_entities_endpoint(self) -> None:
        client, rec = _client([(lambda r: r.url.path.endswith("/entities"), lambda r: httpx.Response(200, json=ENTITIES))])
        body = client.list_entities(ARM_INCIDENT["name"])
        self.assertEqual(len(body["entities"]), 4)
        call = next(c for c in rec.calls if c.url.path.endswith("/entities"))
        self.assertEqual(call.method, "POST")
        self.assertIn(f"/incidents/{ARM_INCIDENT['name']}/entities", call.url.path)

    def test_rejects_incident_names_that_are_not_resource_names(self) -> None:
        client, _ = _client([])
        with self.assertRaises(ValueError):
            client.list_entities("../../evil")


class TestNormalization(unittest.TestCase):
    def test_normalizes_arm_incident_and_entities(self) -> None:
        n = normalize_sentinel_incident(ARM_INCIDENT, ENTITIES, alerts=[])
        self.assertEqual(n["provider_incident_id"], ARM_INCIDENT["name"])
        self.assertEqual(n["incident_number"], 3177)
        self.assertEqual(n["severity"], "Low")  # Informational → Low
        self.assertEqual(n["identities"], ["alice@contoso.com"])
        self.assertEqual(n["ip_addresses"], ["203.0.113.10"])
        self.assertEqual(n["devices"], ["LAPTOP-FIN-09.corp.contoso.com"])
        self.assertEqual(n["provider_metadata"]["provider_status"], "New")
        self.assertEqual(n["provider_metadata"]["last_modified_utc"], "2026-12-01T10:05:00Z")
        self.assertEqual(n["provider_metadata"]["tactics"], ["InitialAccess"])
        self.assertEqual(n["provider_metadata"]["aad_user_ids"], ["aad-1"])
        self.assertEqual(n["provider_metadata"]["ip_locations"]["203.0.113.10"]["countryCode"], "NL")

    def test_normalizes_logic_app_webhook_object_shape(self) -> None:
        payload = {"object": ARM_INCIDENT, "workspaceInfo": {"WorkspaceName": "ws-sec"}}
        n = normalize_sentinel_incident(payload, None, alerts=[])
        self.assertEqual(n["provider_incident_id"], ARM_INCIDENT["name"])

    def test_missing_title_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            normalize_sentinel_incident({"name": "abc", "properties": {}}, None, alerts=[])


class TestKqlSafety(unittest.TestCase):
    def test_signin_by_user_embeds_only_validated_upn(self) -> None:
        q = build_kql("signin_by_user", upn="alice@contoso.com", start="2026-12-01T00:00:00Z", end="2026-12-02T00:00:00Z")
        self.assertIn('UserPrincipalName =~ "alice@contoso.com"', q)
        self.assertIn("datetime(2026-12-01T00:00:00Z)", q)

    def test_rejects_kql_injection_in_upn(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_kql("signin_by_user", upn='alice@contoso.com" | union *', start="2026-12-01T00:00:00Z", end="2026-12-02T00:00:00Z")

    def test_rejects_invalid_ip(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_kql("signin_by_ip", ip="10.0.0.1; drop", start="2026-12-01T00:00:00Z", end="2026-12-02T00:00:00Z")

    def test_rejects_unknown_template(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_kql("anything_the_llm_wants", start="2026-12-01T00:00:00Z", end="2026-12-02T00:00:00Z")

    def test_rejects_non_iso_timestamps(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_kql("signin_by_user", upn="a@b.com", start="now()", end="2026-12-02T00:00:00Z")
