import { useState } from "react";
import { Mono, Notice, PageHeader, SkeletonTable, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";

const PAGE = 100;
const GROUPS: Record<string, (op: string) => boolean> = {
  all: () => true,
  lifecycle: (op) => op === "lifecycle_transition" || op.startsWith("case_") || op === "incident_deduplicated",
  investigation: (op) => op.startsWith("investigation") || op === "context_collected" || op === "disposition_evaluated",
  approvals: (op) => op.startsWith("approval"),
  response: (op) => op.startsWith("action_") || op.startsWith("guided_recovery"),
  integrations: (op) => op.startsWith("sentinel") || op.startsWith("integration"),
  access: (op) => op.startsWith("auth") || op.startsWith("user") || op.includes("csrf") || op.includes("authorization"),
};

export function AuditPage({ onSelectCase }: { onSelectCase: (caseId: string) => void }) {
  const [offset, setOffset] = useState(0);
  const [group, setGroup] = useState("all");
  const [failuresOnly, setFailuresOnly] = useState(false);
  const { data, error, loading } = useLoader(() => api.listAudit(PAGE, offset), [offset]);

  const items = (data?.items ?? []).filter(
    (e) => GROUPS[group](e.operation) && (!failuresOnly || ["error", "failed", "denied", "validation_failed"].includes(e.result))
  );

  return (
    <div>
      <PageHeader title="Audit log" intro={data?.durability_notice ?? "Append-only record of every action in this application."} />
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label><span className="label">Show</span>
          <select className="field" value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="all">Everything</option><option value="lifecycle">Lifecycle</option><option value="investigation">Investigation and policy</option>
            <option value="approvals">Approvals</option><option value="response">Response actions</option><option value="integrations">Integrations</option><option value="access">Access</option>
          </select>
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm"><input type="checkbox" checked={failuresOnly} onChange={(e) => setFailuresOnly(e.target.checked)} /> Failures and denials only</label>
      </div>
      {error && <Notice tone="error">{error}</Notice>}
      {loading && !data ? <SkeletonTable rows={8} cols={6} /> : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-line text-muted"><tr>
              <th className="px-3 py-2 font-bold">When</th><th className="px-3 py-2 font-bold">Who</th><th className="px-3 py-2 font-bold">What</th>
              <th className="px-3 py-2 font-bold">Result</th><th className="px-3 py-2 font-bold">Detail</th>
            </tr></thead>
            <tbody>
              {items.map((e) => (
                <tr key={e.event_id} className="border-b border-line/60 align-top">
                  <td className="px-3 py-2 whitespace-nowrap text-muted">{formatTime(e.timestamp)}</td>
                  <td className="px-3 py-2">{e.actor}<div className="text-muted">{e.role}</div></td>
                  <td className="px-3 py-2">{e.operation.replace(/_/g, " ")}<div className="text-muted break-all">{e.target}</div>
                    {e.case_id && <button type="button" className="text-sentinel underline" onClick={() => onSelectCase(e.case_id!)}><Mono>{e.case_id}</Mono></button>}
                  </td>
                  <td className={`px-3 py-2 font-bold ${["error", "failed", "denied", "validation_failed"].includes(e.result) ? "text-bad" : ""}`}>{e.result}</td>
                  <td className="px-3 py-2 text-ink-soft break-words max-w-[50ch]">{e.reason ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center justify-between px-3 py-2 text-sm text-muted">
            <span>{data?.total ?? 0} event(s) recorded</span>
            <span className="flex gap-2">
              <button type="button" className="btn-secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Newer</button>
              <button type="button" className="btn-secondary" disabled={!data || offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Older</button>
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
