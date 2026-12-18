# Stage 5: investigation workspace and report sections, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Make the stage 1–4 analysis visible in the portal and the PDF. Each item is clearly marked as confirmed, suspicious, potential or unknown.

**Architecture:**
- The investigation record keeps its own copy of the analysis as `report["analysis"]`, with real values, not tokens.
- That copy contains:
  - `identity_analysis` from the package;
  - `graph`, from `graph_summary`;
  - `timeline`, from `build_timeline`;
  - `threat_intel`, from the new `summarize_threat_intel`;
  - `follow_up`, copied from the case.
- A new `components/InvestigationWorkspace.tsx` renders that copy under the report, with an SVG attack-path graph.
- `render_case_pdf` adds a section for each part.

**Tech Stack:** FastAPI, React 18 + TypeScript + Tailwind (existing tokens), reportlab. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-15-advanced-itdr-investigation-design.md` (stage 5)

## Global Constraints
- Keep the existing design system: Atkinson Hyperlegible, fog/paper/ink tokens, and existing panels. Status colours are fixed:
  - confirmed = `bad` (solid);
  - suspicious = `warn`;
  - potential = `sentinel` (dashed border);
  - unknown = `muted` (grey).
- Every item that rests on evidence shows its `EvidenceRefs`, which open the evidence table row.
- Empty states say what was not found or not read. They never say "safe" or "clean".
- No production data in fixtures. The browser check uses a labelled test fixture served by a Playwright route.

## Review Focus
1. A report from before v0.14 has no `analysis`. The workspace shows "Not available for this investigation (run it again)", and the PDF leaves the sections out. Test in Tasks 1 and 2.
2. An attack path made only of potential edges is drawn dashed and labelled potential. Test in Task 3 (browser).
3. A threat-intel provider that is unavailable shows "not available", never "clean". Test in Task 1.
4. A narrow screen (390 px) has no horizontal page overflow. The graph scrolls inside its own box. Test in Task 3 (browser).
5. Text from logs is rendered as text, never as HTML. React escapes it, and the PDF goes through `_safe`. Test in Task 2.

---

### Task 1: Store the analysis on the investigation
**Files:** `services/identity_analysis.py` (`summarize_threat_intel`), `services/investigation_package.py`, `services/investigator.py`; test `tests/test_v14_workspace.py`.

**Interfaces:**
- `summarize_threat_intel(evidence) -> list[dict]` returns one entry per IP: `{ip, gti: {verdict, threat_score} | None, abuseipdb: {score, reports} | None, network: {asn, as_name, country} | None, unavailable: [provider…], status, evidence_ids}`.
  - `status` is `malicious` when the GTI verdict is malicious. It is `suspicious` when GTI says suspicious or the AbuseIPDB score is ≥ 50. Otherwise it is `no reputation finding` when at least one reputation source answered, else `unknown`.
- The package's `_identity_analysis` also returns `graph` and `timeline`. These are computed for the stored copy only and kept out of the model payload: the model already has the evidence, and this keeps the prompt size the same.
- `run_investigation` stores `report["analysis"]` holding everything above plus `threat_intel` and `follow_up`, unmasked.

- [x] Failing tests:
  - `test_report_keeps_the_analysis`
  - `test_threat_intel_status`: covers malicious, suspicious, no finding, and an unavailable provider giving unknown.
  - `test_model_payload_has_no_graph_or_timeline`
- [x] Implement, pass, commit.

### Task 2: PDF sections
**Files:** `services/pdf_report.py`; test the same file using `pypdf` text extraction (already used by the PDF tests).

The sections are:
- "Hypotheses"
- "Threat intelligence"
- "Permissions and privileged access"
- "Potential attack paths"
- "Identity and configuration changes"
- "Applications and service principals"
- "Sign-in behaviour"
- "Impact"
- "Follow-up checks"

**Rules:**
- All sections are left out when `analysis` is missing.
- A section is left out when its own part has no data.
- Hypotheses come from `llm`, and are always shown when present.
- [x] Failing tests:
  - `test_pdf_has_analysis_sections`
  - `test_old_report_pdf_still_renders`
  - `test_log_text_is_escaped`: a statement containing `<b>x</b>&` renders as literal text.
- [x] Implement, pass, commit.

### Task 3: Investigation workspace
**Files:**
- `frontend/src/types/investigation.ts` (an `Analysis` type)
- `frontend/src/components/InvestigationWorkspace.tsx`
- `frontend/src/pages/CaseDetailPage.tsx` (render it under `ReportView`)

**Layout:**
- One panel, "Investigation workspace", with a tab row:
  - Hypotheses
  - Identity and access
  - Attack paths
  - Changes
  - Threat intel
  - Behaviour
  - Timeline
  - Impact
- Each tab shows a count. Tabs use `role="tablist"` and arrow-key navigation.
- Attack paths: an SVG with columns by node type (user → group → role/scope/service principal → API).
  - Only nodes on paths are drawn, plus the incident identities.
  - Selecting a path in the list beside the graph highlights its edges.
  - Potential edges are dashed.
  - Edge labels show `kind` and `detail`.
- Impact: five columns, each a coloured band in the status palette: Confirmed, Observed, Potentially exposed, Unknown, If you contain.
- [x] `npm run build` passes.
- [x] Playwright check with a test fixture served via `page.route` (`report.analysis` taken from the backend test fixture):
  - every tab renders;
  - the graph highlights a selected path;
  - no console errors;
  - no page overflow at 390 px.
- [x] Commit.

### Task 4: Docs, version 0.14.0, full checks, package.
