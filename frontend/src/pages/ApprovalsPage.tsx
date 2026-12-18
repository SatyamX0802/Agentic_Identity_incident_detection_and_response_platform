import { useState } from "react";
import { AccessDialog, accessProblem, type AccessProblem } from "../components/AccessDialog";
import { EmptyState, Notice, PageHeader, SeverityBadge, SkeletonTable, errorMessage, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";
import type { ApprovalItem } from "../types/api";

interface Props {
  currentUsername: string;
  isAdmin: boolean;
  onSelectCase: (caseId: string) => void;
}

type View = "pending" | "history";

export function ApprovalsPage({ currentUsername, isAdmin, onSelectCase }: Props) {
  const [view, setView] = useState<View>("pending");
  const { data, error, loading, refresh } = useLoader(() => api.listApprovals(), []);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  const [access, setAccess] = useState<AccessProblem | null>(null);

  async function decide(a: ApprovalItem, decision: "approved" | "rejected") {
    const reason = (reasons[a.approval_id] ?? "").trim();
    setBusy(a.approval_id);
    setMsg(null);
    try {
      await api.decideApproval(a.approval_id, decision, reason);
      const what = `${a.action_id.replace(/_/g, " ")} on ${a.target_id}`;
      if (decision === "approved") {
        const { execution } = await api.executeAction({
          case_id: a.case_id, action_id: a.action_id, target_id: a.target_id, parameters: a.parameters, approval_id: a.approval_id,
        });
        const ok = execution.status === "verified" || execution.status === "submitted";
        setAccess(accessProblem(a.action_id.replace(/_/g, " "), execution.observed_state));
        setMsg({ tone: ok ? "ok" : "error", text: `Approved ${what}. Result: ${execution.status}, verification ${execution.verification_status.replace(/_/g, " ")}.` });
      } else {
        setMsg({ tone: "ok", text: `Rejected: ${what}.` });
      }
      await refresh();
    } catch (err) {
      setMsg({ tone: "error", text: errorMessage(err, "Decision failed.") });
      await refresh();
    } finally {
      setBusy(null);
    }
  }

  const items = data?.items ?? [];
  const pending = items.filter((a) => a.status === "pending");
  const history = items.filter((a) => a.status !== "pending");
  const shown = view === "pending" ? pending : history;

  return (
    <div>
      <AccessDialog problem={access} onClose={() => setAccess(null)} />
      <PageHeader
        title="Approvals"
        intro="Each approval covers one exact action, target and parameter set. Approving runs it straight away. You cannot approve your own request, and critical actions need an administrator."
      >
        <div role="tablist" className="flex gap-2">
          <button type="button" role="tab" aria-selected={view === "pending"} className={view === "pending" ? "btn-primary" : "btn-secondary"} onClick={() => setView("pending")}>
            Waiting ({pending.length})
          </button>
          <button type="button" role="tab" aria-selected={view === "history"} className={view === "history" ? "btn-primary" : "btn-secondary"} onClick={() => setView("history")}>
            History ({history.length})
          </button>
        </div>
      </PageHeader>

      {msg && <div className="mb-3"><Notice tone={msg.tone}>{msg.text}</Notice></div>}
      {error && <Notice tone="error">{error}</Notice>}

      {loading && !data ? (
        <SkeletonTable rows={4} cols={5} />
      ) : shown.length === 0 ? (
        <EmptyState>
          {view === "pending"
            ? "No approvals are waiting. High-impact actions appear here after an investigation."
            : "No decided, expired or invalidated approvals yet."}
        </EmptyState>
      ) : (
        <ul className="space-y-3">
          {shown.map((a) => {
            const own = a.requester.toLowerCase() === currentUsername.toLowerCase();
            const needsAdmin = a.action_risk === "Critical" && !isAdmin;
            const reason = reasons[a.approval_id] ?? "";
            return (
              <li key={a.approval_id} className="panel p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-lg font-bold">{a.action_id.replace(/_/g, " ")}</span>
                      <span className="text-sm text-muted">({a.action_category}, reversible: {a.reversible})</span>
                    </div>
                    <div className="font-mono text-[13px] break-all">{a.target_id}</div>
                    <button type="button" className="mt-1 text-left text-sm text-sentinel underline" onClick={() => onSelectCase(a.case_id)}>
                      {a.case_title ?? a.case_id}
                    </button>
                  </div>
                  <div className="text-right text-sm">
                    <div>Incident risk <SeverityBadge severity={a.risk} /></div>
                    <div>Action risk <SeverityBadge severity={a.action_risk} /></div>
                    <div className="text-muted">Status <strong className="text-ink">{a.status}</strong></div>
                  </div>
                </div>

                <dl className="mt-3 grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[150px_1fr]">
                  <dt className="text-muted">What it does</dt>
                  <dd>{a.action_description}</dd>
                  <dt className="text-muted">Why</dt>
                  <dd>{a.recommendation_rationale ?? "No recommendation rationale recorded."} {a.verdict && <span className="text-muted">(verdict: {a.verdict})</span>}</dd>
                  <dt className="text-muted">Evidence</dt>
                  <dd className="font-mono text-[12.5px]">{a.supporting_evidence_ids.join(", ") || "none cited"}</dd>
                  <dt className="text-muted">Parameters</dt>
                  <dd className="font-mono text-[12.5px] break-all">{JSON.stringify(a.parameters)}</dd>
                  <dt className="text-muted">Requested</dt>
                  <dd>{a.requester}, {formatTime(a.requested_at)}</dd>
                  <dt className="text-muted">Expires</dt>
                  <dd className={a.is_expired ? "text-bad" : ""}>{formatTime(a.expires_at)}</dd>
                  {a.decided_at && (
                    <>
                      <dt className="text-muted">Decision</dt>
                      <dd>{a.approver ?? "system"}, {formatTime(a.decided_at)}: {a.decision_reason}</dd>
                    </>
                  )}
                  {!a.decided_at && a.decision_reason && (
                    <>
                      <dt className="text-muted">Note</dt>
                      <dd>{a.decision_reason}</dd>
                    </>
                  )}
                  <dt className="text-muted">Fingerprint</dt>
                  <dd className="font-mono text-[11.5px] break-all text-muted">{a.action_fingerprint}</dd>
                </dl>

                {a.status === "pending" && (
                  <div className="mt-3 flex flex-wrap items-end gap-2">
                    <label className="min-w-[260px] flex-1">
                      <span className="label">Reason for your decision</span>
                      <input className="field" value={reason} onChange={(e) => setReasons((p) => ({ ...p, [a.approval_id]: e.target.value }))} />
                    </label>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={own || needsAdmin || busy === a.approval_id || reason.trim().length < 3}
                      title={own ? "Someone other than the requester must approve this." : undefined}
                      onClick={() => void decide(a, "approved")}
                    >
                      Approve and run
                    </button>
                    <button type="button" className="btn-danger" disabled={busy === a.approval_id || reason.trim().length < 3} onClick={() => void decide(a, "rejected")}>
                      Reject
                    </button>
                    {needsAdmin && <p className="w-full text-sm text-muted">An administrator has to approve this critical action.</p>}
                    {own && <p className="w-full text-sm text-muted">You requested this, so another user has to approve it. You can still reject it.</p>}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
