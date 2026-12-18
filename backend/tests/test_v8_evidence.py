"""Stage 2: evidence collection for every diagram source, and deterministic correlation (providers mocked)."""

from __future__ import annotations

import json
import unittest

import httpx

from app.integrations.http_base import TOKEN_CACHE
from app.integrations.sentinel import KqlParameterError, build_kql
from app.repositories.memory import InMemoryStore
from app.services.collector import collect_context_for_case
from app.services.correlation import assess_confidence, correlate
from app.services.evidence import build_evidence_record
from app.services.investigation_package import MAX_EVIDENCE_RECORDS, build_investigation_package
from app.services.sentinel_ingest import extract_entities
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV

SP_ID = "11111111-2222-3333-4444-555555555555"
APP_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
KEY_ID = "99999999-8888-7777-6666-555555555555"
START, END = "2026-12-01T00:00:00Z", "2026-12-01T10:00:00Z"


def record(source_type: str, when: str = "2026-12-01T09:41:00Z", *, collection: str = "collected", **fields):
    return build_evidence_record(
        case_id="case_x", source_provider="microsoft_sentinel", source_type=source_type, source_record_id="r",
        event_timestamp=when, entity_references=[], evidence_category="t", normalized_fields=fields, raw_content={},
        collection_status=collection,
    )


def table(row: dict) -> httpx.Response:
    return httpx.Response(200, json={"tables": [{"columns": [{"name": k} for k in row], "rows": [list(row.values())]}]})


def provider(req: httpx.Request) -> httpx.Response:
    host, path = req.url.host, req.url.path
    if host == "login.microsoftonline.com":
        return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    if path.endswith("/transitiveMemberOf"):
        return httpx.Response(200, json={"value": [
            {"@odata.type": "#microsoft.graph.group", "displayName": "Admins of nothing"},
            {"@odata.type": "#microsoft.graph.directoryRole", "displayName": "Security Administrator"}]})
    if path == "/v1.0/oauth2PermissionGrants":
        assert req.url.params["$filter"] == "principalId eq 'aad-1'"
        return httpx.Response(200, json={"value": [{"id": "grant-1", "clientId": "c-1", "consentType": "Principal", "scope": "Mail.Read"}]})
    if path.startswith(("/v1.0/servicePrincipals/", "/v1.0/applications(")) and not path.endswith(("/owners", "/appRoleAssignments")):
        return httpx.Response(200, json={"id": SP_ID, "appId": APP_ID, "displayName": "Payroll sync"})
    if path.endswith(("/providers/Microsoft.Authorization/roleAssignments", "/providers/Microsoft.Authorization/denyAssignments")):
        return httpx.Response(200, json={"value": []})
    if host == "graph.microsoft.com":
        return httpx.Response(200, json={"id": "aad-1", "userPrincipalName": "alice@contoso.com", "userType": "Member"})
    if host == "api.loganalytics.io":
        query = json.loads(req.read())["query"]
        when = {"TimeGenerated": "2026-12-01T09:45:00Z"}
        if "AzureActivity" in query:
            return table({**when, "OperationNameValue": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "ActivityStatusValue": "Success"})
        if "AADServicePrincipalSignInLogs" in query:
            return table({**when, "ServicePrincipalId": SP_ID, "AppId": APP_ID, "ServicePrincipalCredentialKeyId": KEY_ID})
        if "AADUserRiskEvents" in query:
            return table({**when, "RiskEventType": "anomalousToken", "RiskLevel": "high", "RiskState": "atRisk"})
        return httpx.Response(200, json={"tables": []})
    if path.endswith(("/vulnerabilities", "/software")):
        return httpx.Response(200, json={"value": []})
    if path == "/api/machines":
        return httpx.Response(200, json={"value": [{"id": "m-1", "computerDnsName": "laptop-1", "healthStatus": "Active"}]})
    if path == "/api/machines/m-1/alerts":
        return httpx.Response(200, json={"value": [{"id": "al-1", "title": "Credential theft", "severity": "High", "status": "New",
                                                    "alertCreationTime": "2026-12-01T09:46:00Z"}]})
    return httpx.Response(404, json={})


class TestCollection(unittest.TestCase):
    def setUp(self) -> None:
        TOKEN_CACHE.clear()
        cfg = make_config(**SENTINEL_ENV, DEFENDER_TENANT_ID="t", DEFENDER_CLIENT_ID="c", DEFENDER_CLIENT_SECRET="s")
        store = InMemoryStore()
        case = _sentinel_case(identities=["alice@contoso.com"], devices=["LAPTOP-1"], service_principals=[SP_ID])
        store.cases.save(case)
        http = httpx.Client(transport=httpx.MockTransport(provider))
        self.records, self.gaps = collect_context_for_case(
            store, case, actor="s", actor_role="system", config=cfg, http_client=http)
        self.by_type = {r.source_type: r for r in self.records if r.normalized_fields.get("row_count") != 0}

    def test_every_diagram_source_is_collected(self) -> None:
        self.assertEqual(self.gaps, [])
        self.assertLessEqual({"AzureActivity", "ServicePrincipalSignIn", "AADUserRiskEvents", "device_alert", "oauth_grant"}, set(self.by_type))

    def test_directory_roles_are_read_so_admins_are_protected(self) -> None:
        self.assertEqual(self.by_type["user_profile"].normalized_fields["privileged_roles"], ["Security Administrator"])


class TestQueries(unittest.TestCase):
    def test_row_limit_keeps_the_events_closest_to_the_incident(self) -> None:
        self.assertIn("order by TimeGenerated desc", build_kql("signin_by_user", start=START, end=END, upn="a@b.com"))

    def test_service_principal_parameter_must_be_a_guid(self) -> None:
        with self.assertRaises(KqlParameterError):
            build_kql("sp_signin", start=START, end=END, sp='x" or true')

    def test_account_entity_without_upn_is_a_service_principal(self) -> None:
        body = {"entities": [{"kind": "Account", "properties": {"aadUserId": SP_ID, "accountName": "my-app"}}]}
        self.assertEqual(extract_entities(body, {})["service_principals"], [SP_ID])


class TestPackageSelection(unittest.TestCase):
    def test_oversized_package_keeps_alerts_and_the_latest_events(self) -> None:
        old = [record("SigninLogs", f"2026-11-{1 + i // 24:02d}T{i % 24:02d}:00:00Z") for i in range(MAX_EVIDENCE_RECORDS)]
        alert = record("sentinel_alert", "2026-10-01T00:00:00Z")
        latest = record("SigninLogs", "2026-12-01T09:59:00Z")
        pkg = build_investigation_package(_sentinel_case(), [alert, *old, latest], integration_status={})
        self.assertTrue(pkg.truncated)
        self.assertLessEqual({alert.evidence_id, latest.evidence_id}, pkg.evidence_ids)


class TestCorrelation(unittest.TestCase):
    def names(self, *evidence) -> dict[str, str]:
        return {s["signal"]: s["strength"] for s in correlate(list(evidence))}

    def test_password_guessing_followed_by_success(self) -> None:
        who = {"UserPrincipalName": "a@b.com", "IPAddress": "203.0.113.9"}
        fails = [record("SigninLogs", f"2026-12-01T09:0{i}:00Z", ResultType="50126", **who) for i in range(5)]
        success = record("SigninLogs", "2026-12-01T09:10:00Z", ResultType="0", **who)
        self.assertEqual(self.names(*fails, success)["failed_then_successful_signin"], "strong")
        self.assertNotIn("failed_then_successful_signin", self.names(*fails[:4], success))

    def test_dismissed_risk_is_not_a_signal(self) -> None:
        self.assertEqual(self.names(record("AADUserRiskEvents", RiskLevel="high", RiskState="dismissed")), {})
        self.assertEqual(self.names(record("AADUserRiskEvents", RiskLevel="high", RiskState="atRisk")), {"entra_risk_detection": "strong"})

    def test_two_countries_within_an_hour(self) -> None:
        a = record("SigninLogs", "2026-12-01T09:00:00Z", ResultType="0", UserPrincipalName="a@b.com", Location="IN")
        b = record("SigninLogs", "2026-12-01T09:30:00Z", ResultType="0", UserPrincipalName="a@b.com", Location="BR")
        self.assertIn("rapid_country_change", self.names(a, b))

    def test_trusted_signins_count_only_when_all_successes_are_trusted(self) -> None:
        good = {"ResultType": "0", "RiskLevelDuringSignIn": "none", "AuthenticationRequirement": "multiFactorAuthentication",
                "DeviceDetail": '{"isCompliant": true}'}
        self.assertIn("all_signins_trusted", self.names(record("SigninLogs", **good)))
        self.assertNotIn("all_signins_trusted", self.names(record("SigninLogs", **good), record("SigninLogs", ResultType="0")))


class TestConfidence(unittest.TestCase):
    def score(self, verdict: str, cited: list, evidence: list) -> dict:
        return assess_confidence(verdict, [e.evidence_id for e in cited], evidence, correlate(evidence))

    def test_corroborated_complete_evidence_is_high(self) -> None:
        risk = record("AADUserRiskEvents", RiskLevel="high", RiskState="atRisk")
        alert = record("device_alert", severity="High", status="New")
        self.assertEqual(self.score("Likely malicious", [risk, alert], [risk, alert])["level"], "High")

    def test_gaps_lower_the_score(self) -> None:
        risk = record("AADUserRiskEvents", RiskLevel="high", RiskState="atRisk")
        gap = record("machine_profile", collection="failed")
        self.assertLess(self.score("Likely malicious", [risk], [risk, gap])["score"], self.score("Likely malicious", [risk], [risk])["score"])

    def test_verdict_against_the_signals_is_not_high(self) -> None:
        risk = record("AADUserRiskEvents", RiskLevel="high", RiskState="atRisk")
        self.assertNotEqual(self.score("Likely benign", [risk], [risk])["level"], "High")

    def test_the_alert_itself_is_not_corroboration(self) -> None:
        alert = record("sentinel_alert")
        self.assertEqual(self.score("Likely malicious", [alert], [alert])["factors"]["corroboration"], 0)

    def test_inconclusive_is_always_low(self) -> None:
        risk = record("AADUserRiskEvents", RiskLevel="high", RiskState="atRisk")
        self.assertEqual(self.score("Inconclusive", [], [risk])["level"], "Low")
