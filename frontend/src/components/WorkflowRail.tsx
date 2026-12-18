import type { ActionExecution, CaseDetailPublic, GatedAction, Lane, LifecycleState } from "../types/api";
import type { EvidencePublic, InvestigationReport } from "../types/investigation";
import { LifecycleTiming } from "./LifecycleHistory";
import { isProcessing, STATE_LABEL } from "./ui";

const STAGES: { name: string; states: LifecycleState[] }[] = [
  { name: "Threat", states: ["RECEIVED", "NORMALIZING", "TRIAGE_PENDING", "TRIAGING"] },
  { name: "Telemetry", states: ["CONTEXT_COLLECTION_PENDING", "COLLECTING_CONTEXT"] },
  { name: "Investigation", states: ["INVESTIGATION_PENDING", "INVESTIGATING", "INVESTIGATION_VALIDATION"] },
  { name: "Policy gate", states: ["RISK_ASSESSMENT", "POLICY_EVALUATION", "RECOMMENDATION_READY", "PENDING_APPROVAL", "APPROVED", "REJECTED", "INCONCLUSIVE"] },
  { name: "Executor", states: ["RESPONSE_PENDING"] },
  { name: "Verify and close", states: ["VERIFYING", "PENDING_ANALYST_REVIEW", "RESOLVED"] },
];

export const LANE_LABEL: Record<Lane, string> = {
  deny: "Denied",
  auto_execute: "Automatic",
  human_approval: "Human approval",
};

const GATE: { key: Lane | "reinvestigate"; label: string; tone: string }[] = [
  { key: "deny", label: "Deny", tone: "text-bad" },
  { key: "reinvestigate", label: "Needs more evidence", tone: "text-ink" },
  { key: "auto_execute", label: "Auto-execute", tone: "text-ok" },
  { key: "human_approval", label: "Human approval", tone: "text-synth" },
];

/** What the analyst should do next in each state that needs a person. */
const NEXT_STEP: Partial<Record<LifecycleState, string>> = {
  INCONCLUSIVE: "The evidence did not support a conclusion. Collect evidence again, or close the incident with your own finding.",
  FAILED: "The investigation did not finish. Run it again, or close the incident with your own finding.",
  PENDING_APPROVAL: "Response actions are waiting for a decision on the Approvals page.",
  APPROVED: "Approved actions are ready to run from the Approvals page.",
  REJECTED: "The proposed actions were rejected. Review the report and close the incident.",
  PENDING_ANALYST_REVIEW: "Review the report and the response results, then close the incident.",
};

interface Props {
  detail: CaseDetailPublic;
  evidence: EvidencePublic[];
  report: InvestigationReport | null;
  actions: ActionExecution[];
  /** Analyst actions available now, with their button labels. */
  choices: { key: string; label: string }[];
  onChoose: (key: string) => void;
  onOpenApprovals: () => void;
}

/** The six workflow stages, what happened at each one, and which way the gate sent the case. */
export function WorkflowRail({ detail, evidence, report, actions, choices, onChoose, onOpenApprovals }: Props) {
  const visited = new Set(detail.lifecycle_events.map((e) => e.new_state));
  const current = STAGES.findIndex((s) => s.states.includes(detail.status));
  const gated: GatedAction[] = detail.disposition?.actions ?? [];
  const lanes = new Set<string>(gated.map((a) => a.lane));
  if (detail.disposition?.needs_more_evidence) lanes.add("reinvestigate");
  const gaps = evidence.filter((e) => e.collection_status !== "collected").length;
  const outcomes = [
    detail.triage ? detail.triage.incident_type.replace(/_/g, " ") : "Not triaged",
    evidence.length ? `${evidence.length - gaps} records, ${gaps} gaps` : "Not collected",
    report ? `${report.llm.verdict}, ${report.confidence.level.toLowerCase()} confidence` : "No report",
    detail.disposition ? (gated.length ? `Actions checked: ${gated.length}` : "No action proposed") : "Not evaluated",
    `Actions run: ${actions.length}`,
    visited.has("RESOLVED") && detail.status === "RESOLVED" ? "Closed" : `Verified: ${actions.filter((a) => a.status === "verified").length}`,
  ];
  return (
    <section aria-label="Response workflow" className="panel space-y-4 px-4 py-4">
      <ol className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {STAGES.map((stage, i) => {
          const reached = stage.states.some((s) => visited.has(s));
          const active = i === current;
          return (
            <li key={stage.name} aria-current={active ? "step" : undefined} className="flex gap-2.5">
              <span
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full border-2 text-sm font-bold ${
                  reached ? "border-sentinel bg-sentinel text-paper" : "border-line bg-paper text-muted"
                } ${active ? "ring-4 ring-sentinel/25" : ""} ${active && isProcessing(detail) ? "rail-live" : ""}`}
              >
                {i + 1}
              </span>
              <div className="min-w-0">
                <div className={`text-sm font-bold ${reached ? "text-ink" : "text-muted"}`}>{stage.name}</div>
                <div className="text-xs text-ink-soft">{reached ? outcomes[i] : "Not reached"}</div>
                {active && <div className="text-xs font-bold text-sentinel">{STATE_LABEL[detail.status]}</div>}
              </div>
            </li>
          );
        })}
      </ol>
      {detail.disposition && (
        <p className="border-t border-line pt-3 text-sm">
          <span className="text-muted">Gate decision: </span>
          {GATE.map((g, i) => (
            <span key={g.key}>
              {i > 0 && <span className="text-muted">, </span>}
              <span className={lanes.has(g.key) ? `font-bold ${g.tone}` : "text-muted line-through decoration-line"}>{g.label}</span>
              <span className="sr-only">{lanes.has(g.key) ? " (applies)" : " (does not apply)"}</span>
            </span>
          ))}
        </p>
      )}
      {NEXT_STEP[detail.status] && (
        <div className="flex flex-wrap items-center gap-2 rounded border-l-4 border-sentinel bg-sentinel-wash px-3 py-2.5 text-sm">
          <span className="mr-1 font-bold">Next step</span>
          <span className="mr-auto">{NEXT_STEP[detail.status]}</span>
          {["PENDING_APPROVAL", "APPROVED"].includes(detail.status) ? (
            <button type="button" className="btn-primary" onClick={onOpenApprovals}>Open approvals</button>
          ) : (
            choices.map((c) => (
              <button key={c.key} type="button" className="btn-secondary" onClick={() => onChoose(c.key)}>{c.label}</button>
            ))
          )}
        </div>
      )}
      <LifecycleTiming events={detail.lifecycle_events} />
    </section>
  );
}
