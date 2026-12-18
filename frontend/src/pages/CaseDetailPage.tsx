import { useEffect, useRef, useState, type FormEvent } from "react";
import type { NavSection } from "../components/Layout";
import { AccessDialog, accessProblem, type AccessProblem } from "../components/AccessDialog";
import { LifecycleHistory } from "../components/LifecycleHistory";
import { EvidenceExplorer } from "../components/EvidenceExplorer";
import { InvestigationWorkspace } from "../components/InvestigationWorkspace";
import { EvidenceRefs, ReportView } from "../components/ReportView";
import {
  Notice,
  CaseState,
  STATE_LABEL,
  isProcessing,
  SeverityBadge,
  SeverityShift,
  SkeletonTable,
  errorMessage,
  formatTime,
  useLoader,
} from "../components/ui";
import { LANE_LABEL, WorkflowRail } from "../components/WorkflowRail";
import { ApiError, api } from "../lib/api";
import type {
  ActionExecution,
  AnalystAction,
  ApprovalItem,
  AuthSessionResponse,
  CaseDetailPublic,
  ResolutionClassification,
} from "../types/api";
import type { CatalogRecommendation, EvidencePublic, InvestigationPublic, InvestigationReport } from "../types/investigation";

interface Props {
  caseId: string;
  session: AuthSessionResponse;
  onBack: () => void;
  onNavigate: (section: NavSection) => void;
}

interface Bundle {
  detail: CaseDetailPublic;
  evidence: EvidencePublic[];
  investigations: InvestigationPublic[];
  report: InvestigationReport | null;
  approvals: ApprovalItem[];
  actions: ActionExecution[];
}

const ACTION_COPY: Record<AnalystAction, { label: string; help: string }> = {
  investigate: { label: "Run investigation", help: "Runs triage, evidence collection, the Vertex AI investigation and the policy check." },
  resolve: { label: "Resolve incident", help: "Records your decision in this application." },
  reinvestigate: { label: "Run investigation again", help: "Re-reads the incident's entities from Sentinel first; new entities get evidence collected before Vertex AI runs." },
  recollect: { label: "Collect evidence again", help: "Re-reads the incident's entities from Sentinel, re-runs the read-only queries, then investigates again." },
  return_to_review: { label: "Return to review", help: "Moves the incident back to the analyst review queue." },
};

// Most useful first: more evidence before closing.
const NEXT_STEP_ORDER: AnalystAction[] = ["investigate", "recollect", "reinvestigate", "resolve"];

async function loadBundle(caseId: string): Promise<Bundle> {
  const [detail, ev, inv, approvals, actions] = await Promise.all([
    api.getCase(caseId),
    api.listEvidence({ case_id: caseId, limit: 200 }),
    api.listInvestigations(caseId),
    api.listApprovals({ case_id: caseId }),
    api.listActions(caseId),
  ]);
  let report: InvestigationReport | null = null;
  try {
    report = await api.getReport(caseId);
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 404)) throw err;
  }
  return { detail, evidence: ev.items, investigations: inv.items, report, approvals: approvals.items, actions: actions.items };
}

const TABS = [
  { id: "summary", label: "Summary" },
  { id: "analysis", label: "Identity, intel and exposure" },
  { id: "evidence", label: "Evidence" },
  { id: "history", label: "Workflow and history" },
] as const;

export function CaseDetailPage({ caseId, session, onBack, onNavigate }: Props) {
  const { data, error, loading, refresh } = useLoader(
    () => loadBundle(caseId),
    [caseId],
    (b) => !!b && isProcessing(b.detail)
  );
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNote, setActionNote] = useState<string | null>(null);
  const [highlight, setHighlight] = useState<string | null>(null);
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("summary");
  const [decision, setDecision] = useState<AnalystAction | null>(null);
  const [reason, setReason] = useState("");
  const [classification, setClassification] = useState<ResolutionClassification>("Undetermined");
  const [noteText, setNoteText] = useState("");
  const [closeInSentinel, setCloseInSentinel] = useState(false);
  const [access, setAccess] = useState<AccessProblem | null>(null);
  const autoStarted = useRef(false);

  // Opening an incident that has not been investigated starts its investigation (once per visit).
  useEffect(() => {
    const d = data?.detail;
    if (!d || autoStarted.current) return;
    if (d.status === "TRIAGE_PENDING" && d.investigation_status === "not_started") {
      autoStarted.current = true;
      void run("Investigation started.", () => api.startInvestigation(caseId));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data?.detail.status, data?.detail.investigation_status, caseId]);

  async function run<T>(label: string, fn: () => Promise<T>, after?: (result: T) => string | void) {
    setBusy(true);
    setActionError(null);
    setActionNote(null);
    try {
      const result = await fn();
      setActionNote(after?.(result) || label);
      await refresh();
    } catch (err) {
      setActionError(errorMessage(err, "The request failed."));
    } finally {
      setBusy(false);
    }
  }

  function openEvidence(id: string) {
    setHighlight(id);
    setTab("evidence");
    requestAnimationFrame(() => document.getElementById(`ev-${id}`)?.scrollIntoView({ behavior: "smooth", block: "center" }));
  }

  if (loading && !data) {
    return (
      <div role="status" aria-label="Loading incident">
        <span className="skeleton mb-2 block h-7 w-2/3" />
        <span className="skeleton mb-6 block h-3 w-1/3" />
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px] xl:grid-cols-[minmax(0,1fr)_360px]">
          <SkeletonTable rows={7} cols={4} />
          <div className="panel space-y-3 p-4">
            {Array.from({ length: 5 }, (_, i) => <span key={i} className="skeleton block h-4" style={{ width: `${90 - i * 12}%` }} />)}
          </div>
        </div>
      </div>
    );
  }
  if (!data) {
    return (
      <div className="space-y-3">
        <button type="button" onClick={onBack} className="text-sm text-sentinel underline">Back to incidents</button>
        <Notice tone="error">{error ?? "Incident not found."}</Notice>
      </div>
    );
  }

  const { detail, evidence, investigations, report, approvals, actions } = data;
  const sentinelClose = detail.resolution?.sentinel_close;
  const latest = investigations[0] ?? null;
  const meta = detail.provider_metadata as Record<string, unknown>;
  const inPipeline = isProcessing(detail);
  // Actions that already ran or are waiting for a decision need no new request.
  const settled = new Set(
    [...actions.filter((a) => a.status !== "failed"), ...approvals.filter((a) => a.status === "pending" || a.status === "approved")].map(
      (a) => `${a.action_id}|${a.target_id}`
    )
  );
  const canRequestApproval = ["PENDING_ANALYST_REVIEW", "INCONCLUSIVE", "PENDING_APPROVAL", "APPROVED", "REJECTED"].includes(detail.status);

  // Every decision except starting an investigation needs a recorded reason, so it opens the form.
  function chooseDecision(a: AnalystAction) {
    if (a === "investigate") {
      void run("Investigation started.", () => api.startInvestigation(caseId));
      return;
    }
    setDecision(a);
    requestAnimationFrame(() => {
      const panel = document.getElementById("analyst-decision");
      panel?.scrollIntoView({ behavior: "smooth", block: "start" });
      panel?.querySelector("textarea")?.focus({ preventScroll: true });
    });
  }

  async function submitDecision(e: FormEvent) {
    e.preventDefault();
    if (!decision) return;
    const closing = decision === "resolve" && closeInSentinel;
    await run(
      `${ACTION_COPY[decision].label}: done.`,
      () => api.applyLifecycleAction(caseId, decision, reason.trim(), decision === "resolve" ? classification : undefined, closing),
      (updated) => {
        const close = updated.resolution?.sentinel_close;
        if (!close) return;
        setAccess(accessProblem("close the Sentinel incident", close));
        return {
          closed: "Resolved and closed in Microsoft Sentinel.",
          failed: "Resolved here. Closing the Sentinel incident failed.",
          unknown: "Resolved here. Sentinel did not confirm the incident is closed; check it in Sentinel.",
        }[close.status];
      }
    );
    setDecision(null);
    setCloseInSentinel(false);
    setReason("");
  }

  function requestApproval(rec: CatalogRecommendation) {
    void run("Approval requested. It is now in the approval queue.", () =>
      api.requestApproval({ case_id: caseId, action_id: rec.action_id, target_id: rec.target_id, parameters: rec.parameters })
    );
  }

  return (
    <div className="space-y-5">
      <AccessDialog problem={access} onClose={() => setAccess(null)} />
      <header className="sticky top-0 z-20 -mx-4 !-mt-6 space-y-1 border-b border-line bg-fog px-4 pb-3 pt-4 md:-mx-8 md:px-8">
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={onBack} className="mr-1 text-sm font-bold text-sentinel hover:underline">Incidents</button>
          <span aria-hidden className="text-muted">/</span>
          <SeverityShift sentinel={detail.severity} assessed={report?.llm.assessed_severity} />
          <CaseState c={detail} />
        </div>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 className="max-w-[70ch] text-xl font-bold">{detail.title}</h1>
          {report && <a className="btn-primary" href={api.reportPdfUrl(caseId)} download>Download PDF report</a>}
        </div>
        <p className="text-sm text-muted">
          <>
              Sentinel incident{meta.incident_number != null ? <> number <strong className="text-ink">{String(meta.incident_number)}</strong></> : null}{" "}
              <span className="font-mono text-[12.5px]">{detail.provider_incident_id}</span>
              {typeof meta.incident_url === "string" && meta.incident_url.startsWith("https://") && (
                <>
                  {" "}
                  <a className="text-sentinel underline" href={meta.incident_url} target="_blank" rel="noreferrer noopener">
                    Open in Azure portal
                  </a>
                </>
              )}
              {meta.provider_status ? <>, provider status {String(meta.provider_status)}</> : null}
          </>
          . Received {formatTime(detail.created_at)}, updated {formatTime(detail.updated_at)}. Case <span className="font-mono text-[12.5px]">{detail.case_id}</span>.
          {report && <> Activity {formatTime(report.original_incident.first_activity_utc as string)} to {formatTime(report.original_incident.last_activity_utc as string)}
            {(report.original_incident.tactics as string[] | undefined)?.length ? <>, tactics {(report.original_incident.tactics as string[]).join(", ")}</> : null}.</>}
        </p>
      </header>



      {inPipeline && <Notice>Processing: {STATE_LABEL[detail.status]}. This page refreshes automatically.</Notice>}
      {detail.status === "FAILED" && detail.last_error && (
        <Notice tone="error">
          {detail.last_error.stage === "investigation" ? "The investigation failed" : `The ${detail.last_error.stage} stage failed`} with{" "}
          <strong>{detail.last_error.category}</strong>. {detail.last_error.detail} No report was produced; decide below whether to retry or
          resolve manually.
        </Notice>
      )}
      {detail.resolution && (
        <Notice tone="ok">
          Resolved by {detail.resolution.resolved_by} on{" "}
          {formatTime(detail.resolution.resolved_at)} as {detail.resolution.classification}. {detail.resolution.reason}
          {sentinelClose?.status === "closed" && " The Sentinel incident is closed."}
        </Notice>
      )}
      {sentinelClose && sentinelClose.status !== "closed" && (
        <Notice tone="error">
          {sentinelClose.status === "failed" ? "The Sentinel incident was not closed." : "Sentinel did not confirm the incident is closed."}{" "}
          {sentinelClose.error}
          {sentinelClose.required_access && (
            <button type="button" className="ml-2 underline underline-offset-2" onClick={() => setAccess(accessProblem("close the Sentinel incident", sentinelClose))}>
              Required access
            </button>
          )}
        </Notice>
      )}
      {actionError && <Notice tone="error">{actionError}</Notice>}
      {actionNote && <Notice tone="ok">{actionNote}</Notice>}
      {error && <Notice tone="error">Refresh failed: {error}</Notice>}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_320px] xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0">
          <div role="tablist" aria-label="Investigation sections" className="mb-4 flex gap-1 overflow-x-auto border-b border-line">
            {TABS.map((t) => (
              <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`panel-${t.id}`}
                      onClick={() => setTab(t.id)}
                      className={`-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm font-bold ${tab === t.id ? "border-sentinel text-sentinel" : "border-transparent text-ink-soft hover:text-ink"}`}>
                {t.label}{t.id === "evidence" ? ` (${evidence.length})` : ""}
              </button>
            ))}
          </div>
          <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
            {(tab === "summary" || tab === "analysis") && !report && (
            <div className="panel p-5">
                <h2 className="text-xl font-bold">Investigation report</h2>
                <p className="mt-1 text-sm text-muted">
                  {detail.status === "TRIAGE_PENDING" && detail.investigation_status === "not_started"
                    ? "Not investigated yet. Run the investigation to collect evidence and generate the report."
                    : inPipeline
                    ? "The investigation has not finished yet."
                    : latest?.status === "failed"
                      ? `No report: the last investigation failed (${latest.error_category}). Nothing is shown in place of a report.`
                      : "No investigation has completed for this incident."}
                </p>
                {latest?.validation_errors?.length ? (
                  <details className="mt-2 text-sm">
                    <summary className="cursor-pointer font-bold">Why the model output was rejected</summary>
                    <ul className="mt-1 list-disc pl-5 text-bad">
                      {latest.validation_errors.map((v, i) => <li key={i}>{v}</li>)}
                    </ul>
                  </details>
                ) : null}
              </div>
            )}
            {tab === "summary" && report && <ReportView report={report} onOpenEvidence={openEvidence} />}
            {tab === "analysis" && report && <InvestigationWorkspace report={report} onOpenEvidence={openEvidence} />}
            {tab === "evidence" && (
              <section className="panel p-5" aria-label="Evidence">
                <p className="mb-3 text-sm text-muted">Read-only records collected for the current evidence run. Gaps are listed, never treated as safe.</p>
                <EvidenceExplorer evidence={evidence} report={report} selected={highlight} onSelect={setHighlight} />
              </section>
            )}
            {tab === "history" && <div className="mb-5">
              <WorkflowRail
                detail={detail}
                evidence={evidence}
                report={report}
                actions={actions}
                choices={NEXT_STEP_ORDER.filter((a) => detail.analyst_actions.includes(a)).map((a) => ({ key: a, label: ACTION_COPY[a].label }))}
                onChoose={(a) => chooseDecision(a as AnalystAction)}
                onOpenApprovals={() => onNavigate("approvals")}
              />
            </div>}
            {tab === "history" && (
              <section className="panel p-5" aria-label="Lifecycle history">
                <LifecycleHistory events={detail.lifecycle_events} />
              </section>
            )}
          </div>
        </div>

        <aside className="space-y-5">
          <section id="analyst-decision" className="panel p-4" aria-label="Analyst decision">
            <h2 className="text-lg font-bold">Your decision</h2>
            {detail.analyst_actions.length === 0 ? (
              <p className="mt-1 text-sm text-muted">
                {inPipeline ? "Available when the investigation finishes." : "No analyst action applies in this state."}
              </p>
            ) : (
              <form onSubmit={(e) => void submitDecision(e)} className="mt-2 space-y-2">
                <div className="flex flex-wrap gap-2">
                  {detail.analyst_actions.map((a) => (
                    <button
                      key={a}
                      type="button"
                      disabled={busy}
                      onClick={() => chooseDecision(a)}
                      aria-pressed={decision === a}
                      className={decision === a ? "btn-primary" : "btn-secondary"}
                    >
                      {ACTION_COPY[a].label}
                    </button>
                  ))}
                </div>
                {decision && (
                  <>
                    <p className="text-sm text-muted">{ACTION_COPY[decision].help}</p>
                    {decision === "resolve" && (
                      <label className="flex items-start gap-2 text-sm">
                        <input type="checkbox" className="mt-1" checked={closeInSentinel} onChange={(e) => setCloseInSentinel(e.target.checked)} />
                        <span>Also close the incident in Microsoft Sentinel, with this classification and reason.</span>
                      </label>
                    )}
                    {decision === "resolve" && (
                      <label className="block">
                        <span className="label">Classification</span>
                        <select className="field" value={classification} onChange={(e) => setClassification(e.target.value as ResolutionClassification)}>
                          <option value="TruePositive">True positive</option>
                          <option value="BenignPositive">Benign positive</option>
                          <option value="FalsePositive">False positive</option>
                          <option value="Undetermined">Undetermined</option>
                        </select>
                      </label>
                    )}
                    <label className="block">
                      <span className="label">Reason (recorded in the history)</span>
                      <textarea className="field" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} />
                    </label>
                    <button type="submit" className="btn-primary" disabled={busy || reason.trim().length < 3}>
                      {ACTION_COPY[decision].label}
                    </button>
                  </>
                )}
              </form>
            )}
          </section>

          {detail.disposition && (
            <section className="panel p-4" aria-label="Policy evaluation">
              <h2 className="text-lg font-bold">Policy evaluation</h2>
              <p className="text-sm">
                Deterministic risk <SeverityBadge severity={detail.disposition.deterministic_risk} />
                {detail.disposition.ai_assessed_risk && <> (model said {detail.disposition.ai_assessed_risk})</>}
              </p>
              <p className="mt-2 text-sm text-ink-soft">{detail.disposition.reasons.join(" ")}</p>
              <p className="mt-1 text-xs text-muted">Policy {detail.disposition.policy_version}.</p>
            </section>
          )}

          <section className="panel p-4" aria-label="Recommended actions">
            <h2 className="text-lg font-bold">Recommended actions</h2>
            {!report || report.recommendations.length === 0 ? (
              <p className="mt-1 text-sm text-muted">The report recommends no catalog action.</p>
            ) : (
              <ul className="mt-2 space-y-3">
                {report.recommendations.map((rec, i) => {
                  const gate = detail.disposition?.actions.find((a) => a.action_id === rec.action_id && a.target_id === rec.target_id);
                  return (
                  <li key={i} className="border-l-2 border-sentinel pl-3 text-sm">
                    <div className="font-bold">{rec.action_id.replace(/_/g, " ")}</div>
                    <div className="font-mono text-[12.5px] break-all">{rec.target_id}</div>
                    <div className="text-ink-soft">{rec.rationale}</div>
                    <EvidenceRefs ids={rec.evidence_ids} onOpen={openEvidence} />
                    {gate && (
                      <p className="mt-1">
                        <strong>{LANE_LABEL[gate.lane]}</strong>{gate.action_risk && <>, action risk {gate.action_risk.toLowerCase()}</>}. {gate.reasons.join(" ")}
                      </p>
                    )}
                    {!settled.has(`${rec.action_id}|${rec.target_id}`) && (
                      <button type="button" className="btn-secondary mt-1.5" disabled={busy || !canRequestApproval} onClick={() => requestApproval(rec)}>
                        Request approval
                      </button>
                    )}
                  </li>
                  );
                })}
              </ul>
            )}
            <p className="mt-3 text-xs text-muted">Only session revocation runs automatically; every other action waits for an approval.</p>
          </section>

          <section className="panel p-4" aria-label="Approvals">
            <div className="flex items-baseline justify-between">
              <h2 className="text-lg font-bold">Approvals ({approvals.length})</h2>
              <button type="button" className="text-sm text-sentinel underline" onClick={() => onNavigate("approvals")}>Open queue</button>
            </div>
            {approvals.length === 0 ? (
              <p className="mt-1 text-sm text-muted">None requested.</p>
            ) : (
              <ul className="mt-2 space-y-2 text-sm">
                {approvals.map((a) => (
                  <li key={a.approval_id} className="border-b border-line/60 pb-2 last:border-0">
                    <div className="font-bold">{a.action_id.replace(/_/g, " ")} <span className="font-normal text-muted">({a.status})</span></div>
                    <div className="text-muted">Requested by {a.requester}{a.approver ? `, decided by ${a.approver}` : ""}</div>
                    {a.status === "approved" && ["APPROVED", "PENDING_APPROVAL", "PENDING_ANALYST_REVIEW"].includes(detail.status) && (
                      <button
                        type="button"
                        className="btn-primary mt-1.5"
                        disabled={busy}
                        onClick={() =>
                          void run("Response submitted to the provider.", () =>
                            api.executeAction({ case_id: caseId, action_id: a.action_id, target_id: a.target_id, parameters: a.parameters, approval_id: a.approval_id }),
                            ({ execution }) => {
                              setAccess(accessProblem(a.action_id.replace(/_/g, " "), execution.observed_state));
                              if (!["verified", "submitted"].includes(execution.status)) return `Result: ${execution.status}, verification ${execution.verification_status.replace(/_/g, " ")}.`;
                            }
                          )
                        }
                      >
                        Run approved response
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {actions.length > 0 && (
            <section className="panel p-4" aria-label="Response actions">
              <h2 className="text-lg font-bold">Response actions</h2>
              <ul className="mt-2 space-y-1.5 text-sm">
                {actions.map((x) => (
                  <li key={x.execution_id}>
                    <strong>{x.action_id.replace(/_/g, " ")}</strong> — {x.status}, verification {x.verification_status}
                    {accessProblem(x.action_id.replace(/_/g, " "), x.observed_state) && (
                      <button type="button" className="ml-2 text-sentinel underline underline-offset-2"
                        onClick={() => setAccess(accessProblem(x.action_id.replace(/_/g, " "), x.observed_state))}>
                        Required access
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="panel p-4" aria-label="Investigation runs">
            <h2 className="text-lg font-bold">Investigation runs ({investigations.length})</h2>
            <ul className="mt-2 space-y-2 text-sm">
              {investigations.map((r) => (
                <li key={r.investigation_id}>
                  <div>
                    <span className={r.status === "completed" ? "font-bold text-ok" : "font-bold text-bad"}>{r.status}</span>{" "}
                    {r.error_category && <span className="text-bad">({r.error_category})</span>} {formatTime(r.completed_at)}
                  </div>
                  <div className="text-muted">
                    {r.provider_used === "vertex_ai" ? `Vertex AI ${r.model_name}` : r.provider_used}
                    {r.retry_count > 0 && `, ${r.retry_count} correction retry`}
                  </div>
                </li>
              ))}
              {investigations.length === 0 && <li className="text-muted">None yet.</li>}
            </ul>
          </section>

          <section className="panel p-4" aria-label="Notes">
            <h2 className="text-lg font-bold">Notes ({detail.notes.length})</h2>
            <form
              className="mt-2 flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (!noteText.trim()) return;
                void run("Note added.", async () => {
                  await api.addCaseNote(caseId, noteText.trim());
                  setNoteText("");
                });
              }}
            >
              <label className="sr-only" htmlFor="note">Note</label>
              <input id="note" className="field" value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Add a note" />
              <button type="submit" className="btn-secondary" disabled={busy || !noteText.trim()}>Add</button>
            </form>
            <ul className="mt-2 space-y-2 text-sm">
              {detail.notes.map((n) => (
                <li key={n.note_id}>
                  <div className="text-muted">{n.author}, {formatTime(n.created_at)}</div>
                  <div>{n.content}</div>
                </li>
              ))}
            </ul>
          </section>

          <p className="text-xs text-muted">Signed in as {session.user.username}.</p>
        </aside>
      </div>
    </div>
  );
}
