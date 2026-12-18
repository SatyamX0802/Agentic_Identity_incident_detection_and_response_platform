"""v10 stage 1: threat-intel settings, client, evidence and signals."""

from __future__ import annotations

import unittest

import httpx

from app.integrations.http_base import (
    TOKEN_CACHE,
    ProviderIntegrationError,
    assert_allowed_provider_url,
)
from app.integrations.threat_intel import TI_CACHE, ThreatIntelClient
from app.repositories.memory import InMemoryStore
from app.services.collector import collect_context_for_case
from app.services.correlation import assess_confidence, correlate
from app.services.evidence import build_evidence_record
from tests.helpers import make_config
from tests.test_v6_collector import _sentinel_case
from tests.test_v6_sentinel_adapter import SENTINEL_ENV
from tests.test_v8_evidence import provider

TI_ENV = {"GTI_API_KEY": "g", "ABUSEIPDB_API_KEY": "a", "IPINFO_TOKEN": "i"}


class TestSettings(unittest.TestCase):
    def test_threat_intel_keys_are_read_and_reported(self) -> None:
        config = make_config(**TI_ENV)
        self.assertEqual((config.gti_api_key, config.abuseipdb_api_key, config.ipinfo_token), ("g", "a", "i"))
        status = config.integration_config_status()
        self.assertEqual({status[k] for k in ("gti", "abuseipdb", "ipinfo")}, {"CONFIGURED"})
        self.assertEqual(make_config().integration_config_status()["gti"], "NOT CONFIGURED")
        for url in ("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", "https://api.abuseipdb.com/api/v2/check",
                    "https://api.ipinfo.io/lite/8.8.8.8"):
            assert_allowed_provider_url(url)


GTI_BODY = {"data": {"attributes": {
    "gti_assessment": {"verdict": {"value": "VERDICT_MALICIOUS"}, "severity": {"value": "SEVERITY_HIGH"}, "threat_score": {"value": 90}},
    "last_analysis_stats": {"harmless": 50, "malicious": 7, "suspicious": 1, "undetected": 30, "timeout": 0},
    "as_owner": "Example Hosting", "asn": 64500, "country": "NL", "last_analysis_date": 1765700000}}}
ABUSE_BODY = {"data": {"ipAddress": "203.0.113.10", "abuseConfidenceScore": 87, "totalReports": 41, "numDistinctUsers": 12,
                       "lastReportedAt": "2026-12-14T10:00:00+00:00", "countryCode": "NL", "isp": "Example Hosting",
                       "domain": "example.net", "usageType": "Data Center/Web Hosting/Transit", "isTor": False,
                       "isWhitelisted": False}}
IPINFO_BODY = {"ip": "203.0.113.10", "asn": "AS64500", "as_name": "Example Hosting", "as_domain": "example.net",
               "country_code": "NL", "country": "Netherlands", "continent_code": "EU", "continent": "Europe"}


class FakeIntel:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status: dict[str, int] = {}

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        status = self.status.get(req.url.host, 200)
        body = {"www.virustotal.com": GTI_BODY, "api.abuseipdb.com": ABUSE_BODY, "api.ipinfo.io": IPINFO_BODY}[req.url.host]
        return httpx.Response(status, json=body if status == 200 else {"errors": [{"detail": "x", "status": status}]})


class ClientBase(unittest.TestCase):
    def setUp(self) -> None:
        TI_CACHE.clear()
        self.fake = FakeIntel()
        self.ti = ThreatIntelClient(make_config(**TI_ENV), client=httpx.Client(transport=httpx.MockTransport(self.fake)),
                                    retry_backoff_seconds=0)


class TestClient(ClientBase):
    def test_each_provider_is_normalized(self) -> None:
        gti = self.ti.gti_ip("203.0.113.10")
        self.assertEqual((gti["verdict"], gti["severity"], gti["threat_score"], gti["malicious"]),
                         ("VERDICT_MALICIOUS", "SEVERITY_HIGH", 90, 7))
        abuse = self.ti.abuseipdb_ip("203.0.113.10")
        self.assertEqual((abuse["abuse_confidence_score"], abuse["total_reports"], abuse["usage_type"]),
                         (87, 41, "Data Center/Web Hosting/Transit"))
        info = self.ti.ipinfo_ip("203.0.113.10")
        self.assertEqual((info["asn"], info["as_name"], info["country_code"]), ("AS64500", "Example Hosting", "NL"))
        self.assertTrue(all("retrieved_at" in r for r in (gti, abuse, info)))

    def test_keys_are_sent_as_documented(self) -> None:
        self.ti.gti_ip("203.0.113.10")
        self.ti.abuseipdb_ip("203.0.113.10")
        self.ti.ipinfo_ip("203.0.113.10")
        gti, abuse, info = self.fake.requests
        self.assertEqual((gti.headers["x-apikey"], gti.headers["x-tool"]), ("g", "aiir-platform"))
        self.assertEqual(gti.url.path, "/api/v3/ip_addresses/203.0.113.10")
        self.assertEqual((abuse.headers["Key"], abuse.url.params["ipAddress"], abuse.url.params["maxAgeInDays"]),
                         ("a", "203.0.113.10", "90"))
        self.assertEqual((info.url.path, info.url.params["token"]), ("/lite/203.0.113.10", "i"))

    def test_a_cached_answer_is_reused(self) -> None:
        self.ti.ipinfo_ip("203.0.113.10")
        self.ti.ipinfo_ip("203.0.113.10")
        self.assertEqual(len(self.fake.requests), 1)

    def test_rate_limit_is_reported_not_clean(self) -> None:
        self.fake.status["api.abuseipdb.com"] = 429
        with self.assertRaises(ProviderIntegrationError) as ctx:
            self.ti.abuseipdb_ip("203.0.113.10")
        self.assertEqual(ctx.exception.category, "rate_limited")
        self.assertNotIn(("abuseipdb", "203.0.113.10"), TI_CACHE)

    def test_missing_key_is_not_configured(self) -> None:
        ti = ThreatIntelClient(make_config(), client=httpx.Client(transport=httpx.MockTransport(self.fake)),
                                    retry_backoff_seconds=0)
        with self.assertRaises(ProviderIntegrationError) as ctx:
            ti.gti_ip("203.0.113.10")
        self.assertEqual(ctx.exception.category, "not_configured")
        self.assertEqual(self.fake.requests, [])


class TestEvidence(unittest.TestCase):
    def collect(self, ips: list[str], **env: str):
        TOKEN_CACHE.clear()
        TI_CACHE.clear()
        self.fake = FakeIntel()

        def route(req: httpx.Request) -> httpx.Response:
            if req.url.host in {"www.virustotal.com", "api.abuseipdb.com", "api.ipinfo.io"}:
                return self.fake(req)
            return provider(req)

        store = InMemoryStore()
        case = _sentinel_case(ip_addresses=ips)
        store.cases.save(case)
        records, _ = collect_context_for_case(store, case, actor="s", actor_role="system",
                                              config=make_config(**SENTINEL_ENV, **env),
                                              http_client=httpx.Client(transport=httpx.MockTransport(route)))
        return {r.source_type: r for r in records if r.evidence_category in {"threat_intel", "collection_gap", "network"}
                and r.source_provider != "microsoft_sentinel"}

    def test_public_ips_get_threat_intel_evidence(self) -> None:
        found = self.collect(["8.8.8.8"], **TI_ENV)
        self.assertEqual({k: v.collection_status for k, v in found.items()},
                         {"gti_ip_report": "collected", "abuseipdb_ip_check": "collected", "ipinfo_ip": "collected"})
        self.assertEqual(found["gti_ip_report"].normalized_fields["verdict"], "VERDICT_MALICIOUS")
        self.assertEqual(found["gti_ip_report"].entity_references, ["8.8.8.8"])
        self.assertEqual(found["ipinfo_ip"].provenance, "ipinfo:ip:8.8.8.8")

    def test_private_ips_are_never_sent(self) -> None:
        found = self.collect(["10.0.0.5"], **TI_ENV)
        self.assertEqual(self.fake.requests, [])
        self.assertEqual(list(found), ["ip_classification"])
        self.assertEqual(found["ip_classification"].normalized_fields,
                         {"ip": "10.0.0.5", "scope": "private or reserved", "threat_intel": "not looked up"})

    def test_unconfigured_provider_is_a_gap(self) -> None:
        found = self.collect(["8.8.8.8"], GTI_API_KEY="g")
        self.assertEqual(found["gti_ip_report"].collection_status, "collected")
        self.assertEqual(found["abuseipdb_ip_check"].collection_status, "missing")
        self.assertEqual(found["ipinfo_ip"].normalized_fields["status"], "INTEGRATION NOT CONFIGURED")


def ti_record(source_type: str, **fields):
    return build_evidence_record(
        case_id="case_x", source_provider="threat_intel", source_type=source_type, source_record_id=source_type,
        event_timestamp="2026-12-15T10:00:00Z", entity_references=[fields.get("ip", "8.8.8.8")],
        evidence_category="threat_intel", normalized_fields={"ip": "8.8.8.8", **fields}, raw_content={})


class TestSignals(unittest.TestCase):
    def names(self, *evidence) -> dict[str, str]:
        return {s["signal"]: s["strength"] for s in correlate(list(evidence))}

    def test_malicious_verdict_is_a_strong_signal(self) -> None:
        self.assertEqual(self.names(ti_record("gti_ip_report", verdict="VERDICT_MALICIOUS"),
                                    ti_record("abuseipdb_ip_check", abuse_confidence_score=90)),
                         {"malicious_ip_reputation": "strong"})

    def test_abuse_score_threshold(self) -> None:
        self.assertEqual(self.names(ti_record("abuseipdb_ip_check", abuse_confidence_score=49)), {})
        self.assertEqual(self.names(ti_record("abuseipdb_ip_check", abuse_confidence_score=50)),
                         {"suspicious_ip_reputation": "moderate"})
        self.assertEqual(self.names(ti_record("gti_ip_report", verdict="VERDICT_SUSPICIOUS")),
                         {"suspicious_ip_reputation": "moderate"})

    def test_ipinfo_alone_is_no_signal(self) -> None:
        self.assertEqual(self.names(ti_record("ipinfo_ip", asn="AS15169", country_code="US")), {})

    def test_threat_intel_counts_once_for_corroboration(self) -> None:
        records = [ti_record(t) for t in ("gti_ip_report", "abuseipdb_ip_check", "ipinfo_ip")]
        result = assess_confidence("Likely malicious", [r.evidence_id for r in records], records, [])
        self.assertEqual(result["independent_sources"], ["threat_intel"])
