"""Incident report PDF, rendered only from stored case data (no generated or canned findings)."""

from __future__ import annotations

import io
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.repositories.memory import (
    ActionExecutionRecord,
    ApprovalRecord,
    CaseRecord,
    EvidenceRecord,
    InvestigationRecord,
)
from app.services.evidence import normalize_utc_timestamp

FONTS = Path(__file__).resolve().parent.parent / "assets" / "fonts"
for _name, _file in (("Body", "AtkinsonHyperlegible-Regular"), ("Body-Bold", "AtkinsonHyperlegible-Bold"), ("Fallback", "DejaVuSans")):
    pdfmetrics.registerFont(TTFont(_name, FONTS / f"{_file}.ttf"))
pdfmetrics.registerFontFamily("Body", normal="Body", bold="Body-Bold", italic="Body", boldItalic="Body-Bold")
_GLYPHS = pdfmetrics.getFont("Body").face.charToGlyph

INK, SOFT, MUTED, LINE, FOG, BLUE = map(
    HexColor, ("#18222B", "#33414D", "#5B6873", "#CBD3DA", "#EEF1F4", "#2457A6"))
TONE = {
    "Critical": "#B3261E", "High": "#C4581A", "Medium": "#8C7A00", "Low": "#3D7A4F",
    "Likely malicious": "#B3261E", "Suspicious": "#C4581A", "Inconclusive": "#8C7A00", "Likely benign": "#3D7A4F",
}
LANES = {"auto_execute": "Automatic", "human_approval": "Human approval", "deny": "Denied"}
MARGIN = 18 * mm
WIDTH = A4[0] - 2 * MARGIN
MAX_REGISTER_CHARS = 700

BODY = ParagraphStyle("body", fontName="Body", fontSize=9.5, leading=13.5, textColor=INK)
SMALL = ParagraphStyle("small", BODY, fontSize=8, leading=10.8)
NOTE = ParagraphStyle("note", SMALL, textColor=MUTED)
HEADER = ParagraphStyle("header", SMALL, fontName="Body-Bold", textColor=SOFT)
HEADING = ParagraphStyle("heading", BODY, fontName="Body-Bold", fontSize=13.5, leading=17, spaceBefore=15, spaceAfter=5)
LEAD = ParagraphStyle("lead", BODY, fontSize=11, leading=16)
FINDING_TITLES = {
    "suspicious_signin_activity": "Suspicious sign-in activity",
    "authentication_findings": "Authentication",
    "privilege_and_role_findings": "Privileges and roles",
    "azure_activity_findings": "Azure activity",
    "defender_xdr_findings": "Defender",
    "sentinel_findings": "Sentinel",
    "gcp_findings": "Google Cloud",
}


def _safe(value: Any) -> str:
    """Escape markup and switch to a wider font for characters the main font lacks."""
    text = str(value)
    missing = any(ord(c) not in _GLYPHS for c in text if not c.isspace())
    return f'<font name="Fallback">{escape(text)}</font>' if missing else escape(text)


def _p(value: Any, style: ParagraphStyle = BODY) -> Paragraph:
    return Paragraph(_safe(value), style)


def _words(identifier: str) -> str:
    return identifier.replace("_", " ").capitalize()


def _time(value: Any) -> str:
    return normalize_utc_timestamp(value).strftime("%d %b %Y %H:%M:%S") if value else "Not recorded"


def _cited(text: str, ids: list[str], style: ParagraphStyle = BODY) -> Paragraph:
    refs = f' <font size="7.5" color="#2457A6">[{escape(", ".join(ids))}]</font>' if ids else ""
    return Paragraph(_safe(text) + refs, style)


def _table(headers: list[str], rows: list[list[Any]], widths: list[float]) -> Table:
    """Full-width table; `widths` are proportions. The header repeats on every page."""
    cells = [[_p(h, HEADER) for h in headers]]
    cells += [[c if isinstance(c, Flowable) else _p(c, SMALL) for c in row] for row in rows]
    return Table(cells, colWidths=[WIDTH * w / sum(widths) for w in widths], repeatRows=1, splitInRow=1, style=TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BACKGROUND", (0, 0), (-1, 0), FOG), ("LINEBELOW", (0, 1), (-1, -1), 0.5, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))


class WorkflowStrip(Flowable):
    """The six workflow stages with what happened at each one."""

    def __init__(self, stages: list[tuple[str, str]]) -> None:
        super().__init__()
        self.stages = stages
        self.height = 25 * mm

    def wrap(self, *_: float) -> tuple[float, float]:
        return WIDTH, self.height

    def draw(self) -> None:
        step, y = WIDTH / len(self.stages), self.height - 4 * mm
        self.canv.setStrokeColor(BLUE)
        self.canv.setLineWidth(1.5)
        self.canv.line(3 * mm, y, step * (len(self.stages) - 1) + 3 * mm, y)
        for i, (name, outcome) in enumerate(self.stages):
            x = i * step
            self.canv.setFillColor(BLUE)
            self.canv.circle(x + 3 * mm, y, 3 * mm, stroke=0, fill=1)
            self.canv.setFillColor(white)
            self.canv.setFont("Body-Bold", 8.5)
            self.canv.drawCentredString(x + 3 * mm, y - 3, str(i + 1))
            text = Paragraph(f"<b>{escape(name)}</b><br/>{_safe(outcome)}", SMALL)
            _, used = text.wrap(step - 3 * mm, self.height)
            text.drawOn(self.canv, x, y - 5 * mm - used)


def _workflow(case: CaseRecord, run: InvestigationRecord, evidence: list[EvidenceRecord], actions: list[dict[str, Any]],
              executions: list[ActionExecutionRecord]) -> WorkflowStrip:
    gaps = sum(e.collection_status != "collected" for e in evidence)
    lanes = [f"{sum(a['lane'] == lane for a in actions)} {label.lower()}" for lane, label in LANES.items()
             if any(a["lane"] == lane for a in actions)]
    verified = sum(x.status == "verified" for x in executions)
    return WorkflowStrip([
        ("Threat", _words(case.triage.incident_type) if case.triage else "Not triaged"),
        ("Telemetry", f"{len(evidence) - gaps} records, {gaps} gaps"),
        ("Investigation", str(run.verdict)),
        ("Policy gate", ", ".join(lanes) or "No action proposed"),
        ("Executor", f"Actions run: {len(executions)}"),
        ("Verify and close", f"Verified: {verified}. {_words(case.status.lower())}"),
    ])


def _cover(case: CaseRecord, run: InvestigationRecord, report: dict[str, Any]) -> list[Flowable]:
    title = ParagraphStyle("title", BODY, fontName="Body-Bold", fontSize=19, leading=24, textColor=white)
    label = ParagraphStyle("label", SMALL, textColor=HexColor("#B9C6D2"))
    reference = f"Reference {case.case_id}. Source: {case.source_type}, {case.provider_incident_id or case.incident_id}."
    banner = Table([[_p("Identity incident report", label)], [_p(case.title, title)], [_p(reference, label)]], colWidths=[WIDTH],
                   style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), INK), ("LEFTPADDING", (0, 0), (-1, -1), 14),
                                     ("RIGHTPADDING", (0, 0), (-1, -1), 14), ("TOPPADDING", (0, 0), (-1, 0), 14),
                                     ("BOTTOMPADDING", (0, 1), (-1, 1), 8), ("BOTTOMPADDING", (0, -1), (-1, -1), 14)]))

    def fact(name: str, value: str) -> list[Flowable]:
        style = ParagraphStyle("fact", BODY, fontName="Body-Bold", fontSize=14, leading=18, textColor=HexColor(TONE.get(value, "#18222B")))
        return [_p(name, NOTE), _p(value, style)]

    confidence = report["confidence"]
    risk = (case.disposition or {}).get("deterministic_risk") or str(run.risk_level)
    facts = Table([[fact("Verdict", str(run.verdict)), fact("Incident risk", risk),
                    fact("Evidence confidence", f"{confidence['level']}, {confidence['score']}/100"),
                    fact("Case status", _words(case.status.lower()))]],
                  colWidths=[WIDTH / 4] * 4,
                  style=TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.75, LINE),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 10),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    story: list[Flowable] = [banner, facts, Spacer(1, 10)]
    return story


def _confidence(confidence: dict[str, Any]) -> Table:
    f = confidence["factors"]
    independent = ", ".join(confidence["independent_sources"]) or "none"
    return _table(["Factor", "Score", "Basis"], [
        ["Coverage", f"{f['coverage']} of 40", f"{confidence['sources_answered']} of {confidence['sources_attempted']} evidence sources answered"],
        ["Corroboration", f"{f['corroboration']} of 30", f"Independent sources cited for the verdict: {independent}"],
        ["Agreement", f"{f['agreement']} of 30", "Whether the signals found by code point the same way as the verdict"],
    ], [2, 1.3, 7])


def _response(actions: list[dict[str, Any]], approvals: list[ApprovalRecord], executions: list[ActionExecutionRecord],
              heading: Any) -> list[Flowable]:
    story: list[Flowable] = [heading("Response decisions")]
    if actions:
        story.append(_table(["Action", "Target", "Lane", "Action risk", "Reason"], [
            [_words(a["action_id"]), a["target_id"], LANES[a["lane"]], a["action_risk"] or "Not rated", " ".join(a["reasons"])] for a in actions
        ], [2, 3.4, 1.6, 1.1, 3.8]))
    else:
        story.append(_p("No catalog action was proposed for this incident."))
    if approvals:
        story += [heading("Approvals"), _table(["Action", "Target", "Status", "Requested by", "Decided by", "Reason"], [
            [_words(a.action_id), a.target_id, a.status, a.requester, a.approver or "Waiting", a.decision_reason or ""] for a in approvals
        ], [1.8, 3.2, 1.2, 2.6, 1.4, 2])]
    if executions:
        story += [heading("Executed actions"), _table(["Action", "Target", "Result", "Read-back", "Run by", "Time (UTC)"], [
            [_words(x.action_id), x.target_id, x.status, _words(x.verification_status),
             x.executed_by, _time(x.created_at)] for x in executions
        ], [2, 3.4, 1.3, 1.6, 1.8, 1.8])]
    return story


def _analysis_sections(a: dict[str, Any], section: Any) -> None:
    """Code-computed analysis (stages 1-4). A part with no data is left out."""
    def show(title: str, headers: list[str], rows: list[list[Any]], widths: list[float], note: str = "") -> None:
        if rows:
            section(title, [*([_p(note, NOTE), Spacer(1, 3)] if note else []), _table(headers, rows, widths)], "")

    show("Threat intelligence", ["IP", "Status", "Google TI", "AbuseIPDB", "Network", "Not available"], [[
        t["ip"], t["status"], (t["gti"] or {}).get("verdict") or "-", f"{t['abuseipdb']['score']}/100" if t["abuseipdb"] else "-",
        " ".join(str(v) for v in (t["network"] or {}).values() if v) or "-",
        _cited(", ".join(t["unavailable"]) or "none", t["evidence_ids"], SMALL)] for t in a.get("threat_intel") or []],
        [1.6, 1.4, 1.8, 1.2, 2.4, 2.4], "A source that did not answer is not available, never clean.")
    rows = []
    for p in a.get("permissions") or []:
        rows += [[p["principal"], _words(v["kind"]), v["name"] + (f" via {v['via']}" if v["via"] else "")
                  + (f" (activated until {v['activated_until']})" if v.get("activated_until") else ""), str(v["scope"] or "-"),
                  "yes" if v["privileged"] else "no", v["evidence_id"]] for v in p["verified"]]
        rows += [[p["principal"], "Eligible role", f"{v['name']} (eligible, not active)", str(v["scope"] or "-"),
                  "yes" if v["privileged"] else "no", v["evidence_id"]] for v in p["potential"]]
        rows += [[p["principal"], "Deny assignment", f"{d['name']}: denies {', '.join(d['actions'] or [])}", str(d["scope"] or "-"),
                  "-", d["evidence_id"]] for d in p.get("restrictions") or []]
        rows += [[p["principal"], "Not checked", u, "", "", ""] for u in p["unknown"]]
    show("Permissions and privileged access", ["Principal", "Kind", "Permission", "Scope", "Privileged", "Evidence"], rows,
         [2.4, 1.5, 2.8, 2, 1, 1.4], "Verified permissions are active; eligible roles must be activated first.")
    show("Potential attack paths", ["Path", "Kind"], [[
        _cited(" → ".join([p["steps"][0]["from"].split(":", 1)[1]] + [
            f"{s['to'].split(':', 1)[1]} ({_words(s['kind'])}{', ' + s['detail'] if s['detail'] else ''})" for s in p["steps"]]),
            [s["evidence_id"] for s in p["steps"]], SMALL),
        "potential (eligible)" if p["potential"] else "verified access"] for p in a.get("attack_paths") or []], [8, 2],
        "Potential path: shows reachable access, not an executed attack.")
    show("Identity and configuration changes", ["Time (UTC)", "Change", "Initiated by", "Status"], [[
        _time(c["time"]) if c["time"] else "current state", _cited(f"{_words(c['category'])}: {c['operation']}", c["evidence_ids"], SMALL),
        c["initiated_by"] or "-", c["status"]] for c in a.get("persistence") or []], [2, 5, 2.2, 1.4],
        "Code does not decide whether a change was authorised; an analyst reviews each one.")
    show("Applications and service principals", ["Principal", "Kind", "Findings"], [[
        f"{n['display_name'] or n['principal']}", n["identity_kind"], _cited(" ".join(n["findings"]) or "No finding.", n["evidence_ids"], SMALL)]
        for n in a.get("non_human") or []], [2.6, 1.6, 6])
    show("Sign-in behaviour", ["User", "Baseline", "New countries", "New apps", "New networks (ASN)", "Unusual hours (UTC)"], [[
        b["user"], f"{b['status']} ({b['baseline_signins']} sign-ins"
        + (f", {b['days_with_signins']} of {b['window_days']} days" if b.get("days_with_signins") is not None else "")
        + (", top 200 patterns only" if b.get("truncated") else "") + ")",
        ", ".join(b["new_countries"]) or "-", ", ".join(b["new_apps"]) or "-", ", ".join(b.get("new_asns") or []) or "-",
        ", ".join(str(h) for h in b["unusual_hours"]) or "-"] for b in a.get("behavior") or []],
        [2.4, 2.4, 1.4, 1.6, 1.4, 1.4],
        "Compared with the user's own sign-ins in the 30 days (90 when 30 are too few) before the evidence window. "
        "Supporting only.")
    levels = a.get("blast_levels") or {}
    show("Impact", ["Level", "Entity", "Why"], [
        [title, item["entity"], _cited(item["reason"], item["evidence_ids"], SMALL)]
        for key, title in (("confirmed", "Confirmed"), ("observed", "Observed"), ("potentially_exposed", "Potentially exposed"),
                           ("unknown", "Unknown"), ("remediation_dependencies", "Affected by containment"))
        for item in levels.get(key) or []], [2, 3, 5.2], "Only confirmed entities are named in strong threat evidence.")
    show("Follow-up checks", ["Round", "Asked for", "Run", "Skipped", "Queries"], [[
        str(i + 1), ", ".join(r["requested"]), ", ".join(r["checks_run"]) or "-",
        ", ".join(f"{s['check']} ({s['reason']})" for s in r["skipped"]) or "-", str(r["queries"])]
        for i, r in enumerate((a.get("follow_up") or {}).get("history") or [])], [1, 3, 3, 3, 1])


def render_case_pdf(
    case: CaseRecord,
    run: InvestigationRecord,
    *,
    evidence: list[EvidenceRecord],
    approvals: list[ApprovalRecord],
    executions: list[ActionExecutionRecord],
) -> bytes:
    report = run.report or {}
    body = report["llm"]
    actions = (case.disposition or {}).get("actions") or []
    story = _cover(case, run, report)

    def heading(text: str) -> Flowable:
        story.append(CondPageBreak(32 * mm))
        return _p(text, HEADING)

    def section(text: str, content: list[Flowable], empty: str) -> None:
        title = heading(text)
        story.extend([title, *(content or [_p(empty, NOTE)])])

    story.append(_workflow(case, run, evidence, actions, executions))
    section("Executive summary", [_p(body["executive_summary"], LEAD)], "")
    story += _response(actions, approvals, executions, heading)
    section("Why this confidence", [_p(report["confidence_note"], NOTE), Spacer(1, 3), _confidence(report["confidence"])], "")
    section("Correlated signals", [_table(["Signal", "Points to", "Strength", "What was found"], [
        [_words(s["signal"]), s["direction"], s["strength"], _cited(s["statement"], s["evidence_ids"], SMALL)] for s in report["signals"]
    ], [2.6, 1.2, 1.2, 6])] if report["signals"] else [], "Code found no known threat or benign pattern in the evidence.")

    entities = [[kind, e["value"], _cited(e["role"], e["evidence_ids"], SMALL)] for kind, key in (
        ("Identity", "affected_identities"), ("Device", "affected_devices"), ("IP address", "ip_addresses_and_locations")) for e in body[key]]
    section("Affected entities", [_table(["Type", "Value", "Role in the incident"], entities, [1.3, 4, 5])] if entities else [],
            "No affected entity is supported by evidence.")
    section("Timeline", [_table(["Time (UTC)", "Event"], [
        [_time(t["timestamp"]), _cited(t["event"], t["evidence_ids"], SMALL)] 
        for t in sorted(body["timeline"], key=lambda t: normalize_utc_timestamp(t["timestamp"]))], [2.2, 8])] if body["timeline"] else [],
        "The evidence does not establish a timeline.")

    findings = [[title, f["status"].capitalize(), _cited(f["statement"], f["evidence_ids"], SMALL)]
                for key, title in FINDING_TITLES.items() for f in body[key]]
    section("Findings", [_table(["Area", "Status", "Finding"], findings, [2.4, 1.8, 6.5])] if findings else [], "No findings were recorded.")

    citations = [["For the threat", _cited(c["explanation"], [c["evidence_id"]], SMALL)] for c in body["supporting_evidence"]]
    citations += [["Against the threat", _cited(c["explanation"], [c["evidence_id"]], SMALL)] for c in body["contradicting_evidence"]]
    section("Evidence weighed", [_table(["Direction", "Evidence"], citations, [2, 8])] if citations else [], "No evidence was cited either way.")

    hypotheses = body.get("hypotheses") or []
    if hypotheses:
        section("Hypotheses", [_table(["Explanation", "Status", "Hypothesis and evidence"], [[
            h["explanation_type"], h["status"],
            _cited(h["statement"] + (f" Checks asked for: {', '.join(h['checks_needed'])}." if h["checks_needed"] else ""),
                   h["supporting_evidence_ids"] + h["contradicting_evidence_ids"], SMALL)] for h in hypotheses], [1.6, 1.6, 7])], "")
    if analysis := report.get("analysis"):
        _analysis_sections(analysis, section)

    blast, false_positive, risk = body["blast_radius"], body["false_positive_assessment"], body["risk_assessment"]
    related = run.blast_radius.get("related_entities") or []
    section("Blast radius", [_cited(blast["summary"], blast["evidence_ids"]), *([Spacer(1, 5), _table(
        ["Related entity", "Type", "Certainty", "Possible impact"],
        [[r["entity"], _words(r["entity_type"]), r["certainty"], r["downstream_impact"]] for r in related], [3, 1.8, 1.3, 5])] if related else [])], "")
    section("Assessment", [
        _cited(f"Risk is {risk['level'].lower()}. {risk['rationale']}", risk["evidence_ids"]),
        _cited(f"False-positive likelihood is {false_positive['likelihood']}. {false_positive['rationale']}", false_positive["evidence_ids"]),
    ], "")
    section("Indicators of compromise", [_table(["Type", "Value", "Evidence"], [
        [i["type"], i["value"], ", ".join(i["evidence_ids"])] for i in body["indicators_of_compromise"]], [1.3, 5, 4])]
        if body["indicators_of_compromise"] else [], "No indicator is supported by evidence.")

    steps = [[kind, s["priority"], _cited(f"{s['action'].rstrip('.')}. {s['rationale']}", s["evidence_ids"], SMALL)] for kind, key in (
        ("Next step", "recommended_next_steps"), ("Recovery", "eradication_and_recovery_steps")) for s in body[key]]
    section("Recommended steps", [_table(["Kind", "Priority", "Step"], steps, [1.4, 1.2, 8])] if steps else [], "No further steps were proposed.")
    if case.resolution:
        r = case.resolution
        section("Resolution", [_p(f"{r['classification']}, by {r['resolved_by']} on {_time(r['resolved_at'])} UTC. {r['reason']}")], "")
    section("Gaps and limitations", [_p(x) for x in [*body["missing_evidence"], *body["limitations"]]], "None were recorded.")

    section("Evidence register", [_table(["Evidence ID", "Source", "Time (UTC)", "Status", "Content"], [
        [e.evidence_id, f"{e.source_provider} {e.source_type}", _time(e.event_timestamp), e.collection_status,
         "; ".join(f"{k}: {v}" for k, v in e.normalized_fields.items() if v not in (None, "", [], {}))[:MAX_REGISTER_CHARS]]
        for e in evidence], [1.9, 2.4, 1.7, 1.3, 5])] if evidence else [], "No evidence was collected.")
    section("Audit trail", [_table(["Time (UTC)", "State", "Actor", "Reason"], [
        [_time(e.timestamp), _words(e.new_state.lower()), e.actor, e.reason] for e in case.lifecycle_events], [2.4, 2.4, 2.5, 5])], "")
    model = report["model_information"]
    section("Integrity", [_p(f"Investigation {run.investigation_id}, {model['provider']} {model['model']}, prompt {run.prompt_version}, "
                             f"completed {_time(run.completed_at)} UTC.", NOTE),
                          _p(f"Evidence package SHA-256: {run.evidence_package_sha256}", NOTE)], "")

    generated = f"Generated {datetime.now(UTC):%d %b %Y %H:%M} UTC"

    def footer(canvas: Canvas, doc: BaseDocTemplate) -> None:
        canvas.setStrokeColor(LINE)
        canvas.line(MARGIN, 13 * mm, A4[0] - MARGIN, 13 * mm)
        for text, style in ((f"{case.case_id}. Confidential security report. {generated}.", NOTE),
                            (f"Page {doc.page}", ParagraphStyle("page", NOTE, alignment=TA_RIGHT))):
            line = _p(text, style)
            line.wrap(WIDTH, 10 * mm)
            line.drawOn(canvas, MARGIN, 8.5 * mm)

    output = io.BytesIO()
    document = BaseDocTemplate(output, pagesize=A4, title=f"Incident report {case.case_id}", author="AIIR Platform")
    frame = Frame(MARGIN, 17 * mm, WIDTH, A4[1] - 31 * mm, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    document.addPageTemplates(PageTemplate(frames=[frame], onPage=footer))
    document.build(story)
    return output.getvalue()
