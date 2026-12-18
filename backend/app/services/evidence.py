"""Evidence Engine: normalization, provenance, correlation, and consistent per-case PII pseudonymization."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.repositories.memory import EvidenceRecord

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
GCP_SA_RE = re.compile(r"\b[a-zA-Z0-9._-]+@[a-zA-Z0-9-]+\.iam\.gserviceaccount\.com\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DEVICE_RE = re.compile(r"\b(?:WIN|MAC|LNX|WKSTN|LAPTOP|SRV)-[A-Za-z0-9_-]{2,32}\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"\b(?:USER|SA|SP|IP|DEV)_\d{3}\b")


def normalize_utc_timestamp(raw: datetime | str | None) -> datetime:
    """Normalize any timestamp to timezone-aware UTC."""
    if raw is None:
        return datetime.now(UTC)
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return datetime.now(UTC)


def build_evidence_record(
    *,
    case_id: str,
    source_provider: str,
    source_type: str,
    source_record_id: str,
    event_timestamp: datetime | str | None,
    entity_references: list[str],
    evidence_category: str,
    normalized_fields: dict[str, Any],
    raw_content: dict[str, Any],
    data_classification: str = "internal_security_telemetry",
    collection_status: str = "collected",
    reliability: str = "high",
    provenance: str = "",
) -> EvidenceRecord:
    """Create a canonical normalized EvidenceRecord with UTC timestamps and provenance."""
    now = datetime.now(UTC)
    return EvidenceRecord(
        evidence_id=f"ev_{uuid.uuid4().hex[:10]}",
        case_id=case_id,
        source_provider=source_provider,
        source_type=source_type,
        source_record_id=source_record_id,
        event_timestamp=normalize_utc_timestamp(event_timestamp),
        collection_timestamp=now,
        entity_references=sorted({e.strip() for e in entity_references if e and e.strip()}),
        evidence_category=evidence_category,
        normalized_fields=normalized_fields,
        raw_content=raw_content,
        data_classification=data_classification,
        collection_status=collection_status,
        reliability=reliability,
        provenance=provenance or f"{source_provider}:{source_type}:{source_record_id}",
    )


@dataclass
class PseudonymizationMap:
    """Consistent per-case reversible mapping kept strictly in local application memory."""

    case_id: str
    forward: dict[str, str] = field(default_factory=dict)
    reverse: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=lambda: {"USER": 0, "SA": 0, "IP": 0, "DEV": 0})

    def token_for(self, kind: str, real_value: str) -> str:
        key = real_value.strip().lower()
        if key in self.forward:
            return self.forward[key]
        self._counters[kind] = self._counters.get(kind, 0) + 1
        token = f"{kind}_{self._counters[kind]:03d}"
        self.forward[key] = token
        self.reverse[token] = real_value.strip()
        return token

    def seed(self, kind: str, real_value: str) -> str:
        """Pre-register an exact entity value (e.g. FQDN device names the regexes would split)."""
        return self.token_for(kind, real_value)

    def _mask_seeded(self, text: str) -> str:
        for key in sorted(self.forward, key=len, reverse=True):
            if key and key in text.lower():
                text = re.sub(
                    r"(?<![A-Za-z0-9_.@-])" + re.escape(key) + r"(?![A-Za-z0-9_-])",
                    self.forward[key],
                    text,
                    flags=re.IGNORECASE,
                )
        return text

    def unmask_text(self, text: str) -> str:
        return TOKEN_RE.sub(lambda m: self.reverse.get(m.group(0), m.group(0)), text)

    def unmask_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.unmask_text(obj)
        if isinstance(obj, list):
            return [self.unmask_obj(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.unmask_obj(v) for k, v in obj.items()}
        return obj

    def mask_text(self, text: str) -> str:
        text = self._mask_seeded(text)
        masked = GCP_SA_RE.sub(lambda m: self.token_for("SA", m.group(0)), text)
        masked = EMAIL_RE.sub(lambda m: self.token_for("USER", m.group(0)), masked)
        masked = IPV4_RE.sub(lambda m: self.token_for("IP", m.group(0)), masked)
        masked = DEVICE_RE.sub(lambda m: self.token_for("DEV", m.group(0)), masked)
        return masked

    def mask_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.mask_text(obj)
        if isinstance(obj, list):
            return [self.mask_obj(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.mask_obj(v) for k, v in obj.items()}
        return obj
