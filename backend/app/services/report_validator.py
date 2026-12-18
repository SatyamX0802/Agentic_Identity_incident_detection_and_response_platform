"""Deterministic validation of Vertex AI investigation output (lifecycle stage INVESTIGATION_VALIDATION).

Pure Python, no LLM involvement. A report is accepted only if:
1. it is JSON and validates against `InvestigationReportLLM` (types, enums, bounds);
2. every cited evidence_id belongs to THIS case's current evidence package (cross-case references and
   invented IDs are rejected and reported separately);
3. every SUPPORTED finding, supporting/contradicting citation and timeline entry cites evidence;
4. every entity / IOC / blast-radius / containment target value appears in the evidence package
   (no fabricated users, IPs, devices). A value written as an identifier plus a description, such as
   "IP_002 (Mumbai, IN)", is reduced to the identifier first; the description moves to the role;
5. every timeline timestamp matches a timestamp present in the package (no fabricated times);
6. verdict grounding: malicious/suspicious needs supporting evidence (malicious: beyond the alert itself); benign needs contradicting evidence;
   the same evidence cannot be both supporting and contradicting, and a collection gap can be neither;
7. every strong correlated signal is addressed as supporting or contradicting evidence;
8. tokens, IP addresses and e-mail addresses in free text exist in the package. ATT&CK technique IDs are
   the model's classification, not case data, and are not checked.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ValidationError

from app.models.investigation_report import (
    ENTITY_SECTIONS,
    FINDING_SECTIONS,
    InvestigationReportLLM,
)
from app.services.correlation import ALERT_SOURCES
from app.services.evidence import EMAIL_RE, IPV4_RE, TOKEN_RE, normalize_utc_timestamp
from app.services.investigation_package import InvestigationPackage

MAX_ERRORS = 25
IDENTIFIER_PATTERNS = (TOKEN_RE, IPV4_RE, EMAIL_RE)


@dataclass
class ReportValidationOutcome:
    valid: bool
    errors: list[str] = field(default_factory=list)
    report: InvestigationReportLLM | None = None


def _parse_ts(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return normalize_utc_timestamp(datetime.fromisoformat(text))
    except ValueError:
        return None


def split_identifier(value: str, corpus: str) -> tuple[str, str]:
    """Split "IP_002 (Mumbai, IN)" into ("IP_002", "Mumbai, IN") when the identifier is in the package.

    The value is returned unchanged when it is already in the package or does not hold exactly one identifier.
    """
    if value.strip().lower() in corpus.lower():
        return value, ""
    found = [m for pattern in IDENTIFIER_PATTERNS for m in pattern.finditer(value)]
    if len(found) != 1 or found[0].group(0) not in corpus:
        return value, ""
    match = found[0]
    rest = (value[: match.start()] + value[match.end():]).strip(" ()[]-:,;")
    return match.group(0), rest


def _reduce_identifiers(raw: dict[str, Any], corpus: str) -> None:
    """Move descriptions out of identifier fields so grounding checks the identifier itself."""
    for section in ENTITY_SECTIONS:
        for entity in raw.get(section) or []:
            if isinstance(entity, dict) and isinstance(entity.get("value"), str):
                entity["value"], rest = split_identifier(entity["value"], corpus)
                if rest:
                    entity["role"] = f"{entity.get('role') or ''} ({rest})".strip()
    for ioc in raw.get("indicators_of_compromise") or []:
        if isinstance(ioc, dict) and isinstance(ioc.get("value"), str):
            ioc["value"] = split_identifier(ioc["value"], corpus)[0]
    blast = raw.get("blast_radius")
    if isinstance(blast, dict) and isinstance(blast.get("potentially_affected"), list):
        blast["potentially_affected"] = [
            split_identifier(v, corpus)[0] if isinstance(v, str) else v for v in blast["potentially_affected"]
        ]
    for action in raw.get("recommended_containment_actions") or []:
        if isinstance(action, dict) and isinstance(action.get("target"), str):
            action["target"] = split_identifier(action["target"], corpus)[0]


def parse_model_json(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Decode model output. Returns (object, error)."""
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith("```"):
            text = text.strip("`").removeprefix("json").strip()
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"Output is not valid JSON ({exc.msg} at char {exc.pos})."
    if not isinstance(raw, dict):
        return None, "Output must be a JSON object."
    return raw, None


def prepare_model_output(raw: Any, package: InvestigationPackage) -> tuple[dict[str, Any] | None, str | None]:
    """Decode model output and reduce identifier fields; never adds content."""
    data, error = parse_model_json(raw)
    if data is not None:
        _reduce_identifiers(data, package.corpus)
    return data, error


def ungrounded_values(output: BaseModel, package: InvestigationPackage) -> list[str]:
    """Identifiers anywhere in a model's output that do not exist in the evidence package."""
    text = output.model_dump_json()
    found = {v for pattern in IDENTIFIER_PATTERNS for v in pattern.findall(text)}
    return [f"'{v}' does not appear in the evidence package (possible fabrication)." for v in sorted(found) if v not in package.corpus]


def validate_report(
    raw: Any,
    package: InvestigationPackage,
    *,
    all_evidence_ids: set[str],
) -> ReportValidationOutcome:
    errors: list[str] = []
    raw, error = prepare_model_output(raw, package)
    if raw is None:
        return ReportValidationOutcome(False, [str(error)])
    try:
        report = InvestigationReportLLM.model_validate(raw)
    except ValidationError as exc:
        for err in exc.errors()[:MAX_ERRORS]:
            loc = ".".join(str(p) for p in err.get("loc", ()))
            errors.append(f"Schema: {loc}: {err.get('msg')}")
        return ReportValidationOutcome(False, errors)

    corpus_low = package.corpus.lower()

    def check_ids(where: str, ids: list[str], *, required: bool) -> None:
        if required and not ids:
            errors.append(f"{where}: must cite at least one evidence_id.")
        for ev_id in ids:
            if ev_id in package.evidence_ids:
                continue
            if ev_id in all_evidence_ids:
                errors.append(f"{where}: evidence_id '{ev_id}' belongs to another case or a superseded run.")
            else:
                errors.append(f"{where}: evidence_id '{ev_id}' does not exist in this case's evidence package.")

    def check_value(where: str, value: str) -> None:
        v = (value or "").strip()
        if not v:
            errors.append(f"{where}: value must not be empty.")
        elif v.lower() not in corpus_low:
            errors.append(f"{where}: value '{v}' does not appear in the evidence package (possible fabrication).")

    for section in FINDING_SECTIONS:
        for i, f in enumerate(getattr(report, section)):
            check_ids(f"{section}[{i}] ({f.status})", f.evidence_ids, required=f.status == "SUPPORTED")
    for section in ENTITY_SECTIONS:
        for i, ent in enumerate(getattr(report, section)):
            check_value(f"{section}[{i}]", ent.value)
            check_ids(f"{section}[{i}]", ent.evidence_ids, required=True)
    for i, c in enumerate(report.supporting_evidence):
        check_ids(f"supporting_evidence[{i}]", [c.evidence_id], required=True)
    for i, c in enumerate(report.contradicting_evidence):
        check_ids(f"contradicting_evidence[{i}]", [c.evidence_id], required=True)

    allowed_ts = set(package.evidence_timestamps)
    for key in ("created_utc", "first_activity_utc", "last_activity_utc"):
        parsed = _parse_ts(str(package.payload.get("incident", {}).get(key) or ""))
        if parsed:
            allowed_ts.add(parsed)
    for i, t in enumerate(report.timeline):
        check_ids(f"timeline[{i}]", t.evidence_ids, required=True)
        parsed = _parse_ts(t.timestamp)
        if parsed is None:
            errors.append(f"timeline[{i}]: timestamp '{t.timestamp}' is not ISO-8601.")
        elif not any(abs(parsed - a) <= timedelta(seconds=1) for a in allowed_ts):
            errors.append(f"timeline[{i}]: timestamp '{t.timestamp}' does not match any evidence timestamp.")

    for i, v in enumerate(report.blast_radius.potentially_affected):
        check_value(f"blast_radius.potentially_affected[{i}]", v)
    check_ids("blast_radius", report.blast_radius.evidence_ids, required=False)
    for i, ioc in enumerate(report.indicators_of_compromise):
        check_value(f"indicators_of_compromise[{i}]", ioc.value)
        check_ids(f"indicators_of_compromise[{i}]", ioc.evidence_ids, required=True)
    check_ids("false_positive_assessment", report.false_positive_assessment.evidence_ids, required=False)
    check_ids("risk_assessment", report.risk_assessment.evidence_ids, required=False)
    errors += ungrounded_values(report, package)
    if {h.explanation_type for h in report.hypotheses} != {"malicious", "benign"}:
        errors.append("hypotheses must include at least one malicious and one benign hypothesis.")
    for i, h in enumerate(report.hypotheses):
        check_ids(f"hypotheses[{i}].supporting_evidence_ids", h.supporting_evidence_ids, required=False)
        check_ids(f"hypotheses[{i}].contradicting_evidence_ids", h.contradicting_evidence_ids, required=False)
        if h.status == "supported" and not h.supporting_evidence_ids:
            errors.append(f"hypotheses[{i}] is supported but cites no supporting evidence.")
        if h.status == "refuted" and not h.contradicting_evidence_ids:
            errors.append(f"hypotheses[{i}] is refuted but cites no contradicting evidence.")

    sup = {c.evidence_id for c in report.supporting_evidence}
    con = {c.evidence_id for c in report.contradicting_evidence}
    overlap = sup & con
    if overlap:
        errors.append(f"Evidence {sorted(overlap)} cannot be both supporting and contradicting.")
    gaps = {e["evidence_id"] for e in package.payload["evidence"] if e["collection_status"] != "collected"}
    for ev_id in sorted((sup | con) & gaps):
        errors.append(f"'{ev_id}' is a collection gap and cannot support or contradict the threat.")
    for signal in package.signals:
        if signal["strength"] == "strong" and not (sup | con) & set(signal["evidence_ids"]):
            errors.append(f"Strong signal '{signal['signal']}' is not addressed; cite one of {signal['evidence_ids']}.")
    if report.verdict in {"Likely malicious", "Suspicious"} and not sup:
        errors.append(f"Verdict '{report.verdict}' requires at least one supporting_evidence citation.")
    alerts = {e["evidence_id"] for e in package.payload["evidence"] if e["source_type"] in ALERT_SOURCES}
    if report.verdict == "Likely malicious" and not sup - alerts:
        errors.append("Verdict 'Likely malicious' requires supporting evidence beyond the alert itself.")
    if report.verdict == "Likely benign" and not con:
        errors.append("Verdict 'Likely benign' requires at least one contradicting_evidence citation.")
    if not report.executive_summary.strip():
        errors.append("executive_summary must not be empty.")

    if errors:
        return ReportValidationOutcome(False, errors[:MAX_ERRORS])
    return ReportValidationOutcome(True, [], report)
