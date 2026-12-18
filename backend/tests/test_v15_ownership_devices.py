"""v15: reverse service principal ownership and Defender device vulnerabilities and software."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.ms_read import MicrosoftDefenderReadAdapter, MicrosoftGraphReadAdapter
from app.services.identity_graph import build_graph
from tests.helpers import make_config
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v11_identity_analysis import rec

ALICE_ID = "11111111-2222-3333-4444-555555555555"
ENV = {**SENTINEL_ENV, "DEFENDER_TENANT_ID": "t", "DEFENDER_CLIENT_ID": "d", "DEFENDER_CLIENT_SECRET": "s"}


def client(handler) -> httpx.Client:
    def route(req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        return handler(req)
    return httpx.Client(transport=httpx.MockTransport(route))


class TestReverseOwnership(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        self.requests: list[httpx.Request] = []

    def graph(self, pages: int) -> MicrosoftGraphReadAdapter:
        def handler(req: httpx.Request) -> httpx.Response:
            self.requests.append(req)
            n = len(self.requests)
            body = {"value": [
                {"id": f"sp-{n}a", "appId": "a", "displayName": f"Owned {n}", "servicePrincipalType": "Application",
                 "owners": [{"id": ALICE_ID}]},
                {"id": f"sp-{n}b", "appId": "b", "displayName": "Other", "owners": [{"id": "someone"}]}]}
            if n < pages:
                body["@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/servicePrincipals?$skiptoken={n}"
            return httpx.Response(200, json=body)
        return MicrosoftGraphReadAdapter(make_config(**ENV), client=client(handler))

    def test_service_principals_the_user_owns(self) -> None:
        result = self.graph(2).list_owned_service_principals(ALICE_ID)
        self.assertEqual([s["id"] for s in result["owned"]], ["sp-1a", "sp-2a"])
        self.assertTrue(result["complete"])
        self.assertEqual(self.requests[0].url.params["$expand"], "owners($select=id)")
        self.assertEqual(self.requests[0].url.params["$top"], "100")

    def test_partial_result_is_reported(self) -> None:
        result = self.graph(99).list_owned_service_principals(ALICE_ID)
        self.assertFalse(result["complete"])
        self.assertEqual(result["pages_read"], 10)
        self.assertEqual(len(self.requests), 10)

    def test_ownership_is_a_graph_edge(self) -> None:
        owned = rec("owned_service_principals", {"owned": [{"id": "sp-1a", "displayName": "Owned 1"}], "complete": True,
                                                 "pages_read": 1})
        g = build_graph([owned], ["alice@contoso.com"], [])
        [(u, v, data)] = g.edges(data=True)
        self.assertEqual((u, v, data["kind"]), ("user:alice@contoso.com", "service_principal:sp-1a", "owns"))


class TestDeviceExposure(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/machines/m-1/vulnerabilities":
                return httpx.Response(200, json={"value": [
                    {"id": "CVE-1", "name": "CVE-1", "severity": "Medium", "cvssV3": 5.0, "publicExploit": False},
                    {"id": "CVE-2", "name": "CVE-2", "severity": "Critical", "cvssV3": 9.8, "publicExploit": True,
                     "exploitInKit": True},
                    {"id": "CVE-3", "name": "CVE-3", "severity": "High", "cvssV3": None, "publicExploit": True}]})
            if req.url.path == "/api/machines/m-1/software":
                return httpx.Response(200, json={"value": [
                    {"id": "s-1", "name": "chrome", "vendor": "google", "weaknesses": 0, "publicExploit": False},
                    {"id": "s-2", "name": "openssl", "vendor": "openssl", "weaknesses": 7, "publicExploit": True,
                     "activeAlert": False, "exposedMachines": 3, "impactScore": 6.1}]})
            return httpx.Response(404, json={})
        self.defender = MicrosoftDefenderReadAdapter(make_config(**ENV), client=client(handler))

    def test_vulnerabilities_most_exploitable_first(self) -> None:
        result = self.defender.list_machine_vulnerabilities("m-1")
        self.assertEqual([v["id"] for v in result["items"]], ["CVE-2", "CVE-3", "CVE-1"])
        self.assertEqual(result["total"], 3)

    def test_software_with_weaknesses_first(self) -> None:
        result = self.defender.list_machine_software("m-1")
        self.assertEqual([s["name"] for s in result["items"]], ["openssl", "chrome"])
        self.assertEqual(result["items"][0], {"id": "s-2", "name": "openssl", "vendor": "openssl", "weaknesses": 7,
                                              "publicExploit": True, "activeAlert": False, "exposedMachines": 3,
                                              "impactScore": 6.1})


class TestSummaryAndCollection(unittest.TestCase):
    def test_partial_ownership_is_unknown(self) -> None:
        from app.services.identity_analysis import summarize_permissions
        [s] = summarize_permissions([rec("owned_service_principals", {"owned": [{"id": "sp-1", "displayName": "Payroll"}],
                                                                      "complete": False, "pages_read": 10})])
        self.assertEqual([(v["kind"], v["name"]) for v in s["verified"]], [("owns_service_principal", "Payroll")])
        self.assertEqual(s["unknown"], ["Service principal ownership: only the first 10 pages were read."])

    def test_device_exposure_is_collected(self) -> None:
        from app.repositories.memory import InMemoryStore
        from app.services.collector import collect_context_for_case
        from tests.test_v6_collector import _sentinel_case
        from tests.test_v8_evidence import provider

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.path.endswith("/vulnerabilities"):
                return httpx.Response(200, json={"value": [{"id": "CVE-2", "cvssV3": 9.8, "publicExploit": True}]})
            if req.url.path.endswith("/software"):
                return httpx.Response(403, json={"error": {"code": "Forbidden", "message": "Missing Software.Read.All"}})
            return provider(req)
        TOKEN_CACHE.clear()
        store = InMemoryStore()
        case = _sentinel_case(devices=["laptop-1"])
        store.cases.save(case)
        records, _ = collect_context_for_case(store, case, actor="s", actor_role="system", config=make_config(**ENV),
                                              http_client=httpx.Client(transport=httpx.MockTransport(route)))
        found = {r.source_type: r for r in records}
        self.assertEqual(found["device_vulnerabilities"].normalized_fields["items"][0]["id"], "CVE-2")
        self.assertEqual(found["device_software"].normalized_fields["error_category"], "insufficient_permissions")
