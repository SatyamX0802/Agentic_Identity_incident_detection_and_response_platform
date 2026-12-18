import { useState } from "react";
import { AccessDialog, accessProblem, type AccessProblem } from "../components/AccessDialog";
import { BarList } from "../components/charts";
import { EmptyState, Mono, Notice, PageHeader, SkeletonTable, errorMessage, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";
import type { ActionExecution } from "../types/api";

export function ActionsPage({ isAdmin, onSelectCase }: { isAdmin: boolean; onSelectCase: (caseId: string) => void }) {
  const { data, error, loading, refresh } = useLoader(() => api.listActions(), []);
  const policy = useLoader(() => api.getPolicyConfig(), []);
  const [recovering, setRecovering] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [ack, setAck] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [access, setAccess] = useState<AccessProblem | null>(null);

  async function recover(x: ActionExecution) {
    try {
      await api.recoverAction(x.execution_id, reason.trim(), ack);
      setMsg({ tone: "ok", text: `Recovery recorded for ${x.action_id.replace(/_/g, " ")}.` });
      setRecovering(null);
      setReason("");
      setAck(false);
      await refresh();
    } catch (err) {
      setMsg({ tone: "error", text: errorMessage(err, "Recovery failed.") });
    }
  }

  async function changePolicy(payload: Parameters<typeof api.updatePolicyConfig>[0]) {
    try {
      policy.setData(await api.updatePolicyConfig(payload));
    } catch (err) {
      setMsg({ tone: "error", text: errorMessage(err, "The change failed.") });
    }
  }

  return (
    <div>
      <AccessDialog problem={access} onClose={() => setAccess(null)} />
      <PageHeader title="Response actions" intro="Every action that ran and what the provider reported afterwards.">
        {isAdmin && policy.data && (
          <button type="button" className={policy.data.kill_switch ? "btn-primary" : "btn-danger"} onClick={() => void changePolicy({ kill_switch: !policy.data?.kill_switch })}>
            {policy.data.kill_switch ? "Allow response actions" : "Stop all response actions"}
          </button>
        )}
      </PageHeader>
      {policy.data?.kill_switch && <div className="mb-3"><Notice tone="error">The kill switch is on. No response action can run.</Notice></div>}
      {policy.data?.circuit_breaker_open && (
        <div className="mb-3">
          <Notice tone="warn">
            Rate limit reached. {policy.data.circuit_breaker_reason}{" "}
            {isAdmin && <button type="button" className="font-bold underline" onClick={() => void changePolicy({ reset_circuit_breaker: true })}>Reset the limit</button>}
          </Notice>
        </div>
      )}
      {msg && <div className="mb-3"><Notice tone={msg.tone}>{msg.text}</Notice></div>}
      {error && <Notice tone="error">{error}</Notice>}
      {loading && !data ? <SkeletonTable rows={4} cols={4} /> : !data || data.items.length === 0 ? (
        <EmptyState>No response actions have run yet.</EmptyState>
      ) : (
        <>
        <section className="panel mb-3 p-4">
          <h2 className="mb-3 text-lg font-bold">Verification outcomes</h2>
          <BarList unit="actions" empty="No outcomes yet."
                   rows={[...new Set(data.items.map((x) => x.verification_status))].map((v) => ({
                     label: v.replace(/_/g, " "), value: data.items.filter((x) => x.verification_status === v).length }))} />
        </section>
        <ul className="space-y-3">
          {data.items.map((x) => (
            <li key={x.execution_id} className="panel p-4 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <strong className="text-base">{x.action_id.replace(/_/g, " ")}</strong>
                <span className="text-muted">on</span> <Mono>{x.target_id}</Mono>
              </div>
              <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-[150px_1fr]">
                <dt className="text-muted">Incident</dt><dd><button type="button" className="text-sentinel underline" onClick={() => onSelectCase(x.case_id)}><Mono>{x.case_id}</Mono></button></dd>
                <dt className="text-muted">Result</dt><dd><strong>{x.status}</strong>, verification <strong>{x.verification_status}</strong></dd>
                <dt className="text-muted">States</dt><dd>{x.state_history.join(" › ")}</dd>
                <dt className="text-muted">Run by</dt><dd>{x.executed_by}, {formatTime(x.created_at)}</dd>
                <dt className="text-muted">Recovery</dt><dd>{x.recovery_status ?? "not performed"} — {x.recovery_notes}</dd>
              </dl>
              {accessProblem(x.action_id.replace(/_/g, " "), x.observed_state) && (
                <button type="button" className="btn-secondary mt-3" onClick={() => setAccess(accessProblem(x.action_id.replace(/_/g, " "), x.observed_state))}>
                  Required access
                </button>
              )}
              {x.reversible !== "no" && !x.recovery_status && ["verified", "submitted"].includes(x.status) && (
                recovering === x.execution_id ? (
                  <div className="mt-3 space-y-2">
                    <label className="block"><span className="label">Recovery reason</span><input className="field" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I have checked the recovery preconditions above.</label>
                    <div className="flex gap-2">
                      <button type="button" className="btn-primary" disabled={reason.trim().length < 3 || !ack} onClick={() => void recover(x)}>Record recovery</button>
                      <button type="button" className="btn-secondary" onClick={() => setRecovering(null)}>Cancel</button>
                    </div>
                  </div>
                ) : (
                  <button type="button" className="btn-secondary mt-3" onClick={() => setRecovering(x.execution_id)}>Record recovery</button>
                )
              )}
            </li>
          ))}
        </ul>
        </>
      )}
    </div>
  );
}
