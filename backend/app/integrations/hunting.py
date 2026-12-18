"""Defender XDR advanced hunting through Microsoft Graph runHuntingQuery (read-only).

Only the code-owned templates below can run; every parameter is validated before it is placed in a query, each
query is time-filtered to the evidence window and returns at most 50 rows. Needs ThreatHunting.Read.All
(application) on the reader app.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import (
    CATEGORY_NOT_CONFIGURED,
    ProviderIntegrationError,
    acquire_entra_token,
    request_with_bounded_retry,
)
from app.integrations.ms_read import HOSTNAME_RE
from app.integrations.sentinel import KqlParameterError, _v_guid, _v_ip, _v_time, _v_upn

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
_WINDOW = "where Timestamp between (datetime({start}) .. datetime({end}))"
_TAIL = "order by Timestamp desc | take 50"

# name: (parameter, table, filter, projected columns)
HUNTING_TEMPLATES: dict[str, tuple[str, str, str, str]] = {
    "identity_logons_by_upn": ("upn", "IdentityLogonEvents", "AccountUpn =~ '{upn}'",
                               "ActionType, Application, LogonType, Protocol, FailureReason, DeviceName, IPAddress, "
                               "Location, Isp"),
    "cloud_app_by_object_id": ("object_id", "CloudAppEvents", "AccountObjectId == '{object_id}'",
                               "ActionType, Application, IPAddress, CountryCode, Isp, IsAdminOperation, ObjectName, "
                               "UncommonForUser"),
    "email_threats_to_user": ("upn", "EmailEvents", "RecipientEmailAddress =~ '{upn}' and isnotempty(ThreatTypes)",
                              "SenderFromAddress, SenderIPv4, Subject, ThreatTypes, DetectionMethods, DeliveryAction, "
                              "DeliveryLocation"),
    "alert_evidence_by_upn": ("upn", "AlertEvidence", "AccountUpn =~ '{upn}'",
                              "AlertId, Title, Severity, Categories, ServiceSource, EntityType, EvidenceRole, RemoteIP"),
    # Contextual malware (run only when the incident points at an endpoint, file, phishing or credential theft).
    "alert_files_by_upn": ("upn", "AlertEvidence",
                           "AlertId in ((AlertEvidence | where Timestamp between (datetime({start}) .. datetime({end})) "
                           "| where AccountUpn =~ '{upn}' | distinct AlertId)) and EntityType in ('File', 'Process')",
                           "AlertId, Title, Severity, Categories, AttackTechniques, EntityType, DeviceName, FileName, "
                           "FolderPath, SHA1, SHA256, ThreatFamily, ProcessCommandLine"),
    "alert_evidence_by_device": ("device", "AlertEvidence", "DeviceName =~ '{device}'",
                                 "AlertId, Title, Severity, Categories, AttackTechniques, ServiceSource, EntityType, "
                                 "EvidenceRole, DeviceName, AccountUpn, FileName, FolderPath, SHA1, SHA256, ThreatFamily, "
                                 "ProcessCommandLine, RemoteIP, RemoteUrl"),
    "device_logons_by_device": ("device", "DeviceLogonEvents", "DeviceName =~ '{device}' and ActionType == 'LogonSuccess'",
                                "DeviceName, AccountDomain, AccountName, LogonType, IsLocalAdmin, RemoteIP, "
                                "InitiatingProcessAccountUpn"),
    "email_attachments_to_user": ("upn", "EmailAttachmentInfo",
                                  "RecipientEmailAddress =~ '{upn}' and isnotempty(ThreatTypes)",
                                  "SenderFromAddress, FileName, FileType, SHA256, ThreatTypes, ThreatNames, "
                                  "DetectionMethods, NetworkMessageId"),
    "processes_by_sha256": ("sha256", "DeviceProcessEvents", "SHA256 == '{sha256}'",
                            "DeviceName, AccountUpn, FileName, FolderPath, SHA256, ProcessCommandLine, "
                            "InitiatingProcessFileName, InitiatingProcessAccountUpn"),
    "network_by_remote_ip": ("ip", "DeviceNetworkEvents", "RemoteIP == '{ip}'",
                             "DeviceName, ActionType, RemotePort, RemoteUrl, InitiatingProcessFileName, "
                             "InitiatingProcessAccountUpn"),
}


def _v_pattern(pattern: re.Pattern[str], what: str) -> Any:
    def check(value: Any) -> str:
        text = str(value or "").strip().lower()
        if not pattern.fullmatch(text):
            raise KqlParameterError(f"{what} parameter failed validation.")
        return text
    return check


_VALIDATORS = {"upn": _v_upn, "object_id": _v_guid, "ip": _v_ip, "device": _v_pattern(HOSTNAME_RE, "Device name"),
               "sha256": _v_pattern(SHA256_RE, "SHA-256")}


def build_hunting_query(name: str, *, start: str, end: str, **params: Any) -> str:
    spec = HUNTING_TEMPLATES.get(name)
    if spec is None:
        raise KqlParameterError(f"Hunting template '{name}' is not in the code-owned catalog.")
    param, table, where, columns = spec
    values = {"start": _v_time(start), "end": _v_time(end), param: _VALIDATORS[param](params.get(param))}
    return f"{table} | {_WINDOW} | where {where} | project Timestamp, {columns} | {_TAIL}".format(**values)


class HuntingClient:
    def __init__(self, config: AppConfig, *, client: httpx.Client | None = None) -> None:
        self._config = config
        self._client = client

    def run(self, name: str, *, start: str, end: str, **params: Any) -> list[dict[str, Any]]:
        """Rows keyed by the schema's column names (the service's row key casing is not documented)."""
        query = build_hunting_query(name, start=start, end=end, **params)
        if not (self._config.tenant_id and self._config.client_id and self._config.client_secret):
            raise ProviderIntegrationError("Microsoft Graph credentials are NOT CONFIGURED.", category=CATEGORY_NOT_CONFIGURED)
        client = self._client or httpx.Client(timeout=30.0)
        try:
            c = self._config
            token = acquire_entra_token(client, tenant_id=c.tenant_id, client_id=c.client_id, client_secret=c.client_secret,
                                        scope="https://graph.microsoft.com/.default")
            body = request_with_bounded_retry(
                client, "POST", URL, headers={"Authorization": f"Bearer {token}"},
                json_body={"Query": query, "Timespan": f"{start}/{end}"},
            ).json()
        finally:
            if self._client is None:
                client.close()
        names = {str(col.get("name")).lower(): str(col.get("name")) for col in body.get("schema") or []}
        return [{names.get(k.lower(), k): v for k, v in row.items()} for row in body.get("results") or []]
