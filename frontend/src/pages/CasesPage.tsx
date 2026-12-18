import { useContext, useEffect, useState } from "react";
import { SentinelSyncing } from "../components/Layout";
import {
  EmptyState,
  Mono,
  Notice,
  CaseState,
  PageHeader,
  SkeletonRows,
  SkeletonTable,
  TopProgress,
  isProcessing,
  STATE_LABEL,
  SeverityShift,
  errorMessage,
  formatTime,
  useLoader,
} from "../components/ui";
import { api } from "../lib/api";
import type { LifecycleState, Severity, TimeWindow } from "../types/api";

interface Props {
  onSelectCase: (caseId: string) => void;
}

const PAGE = 25;
const LIST_REFRESH_MS = 30_000;

export function CasesPage({ onSelectCase }: Props) {
  const [status, setStatus] = useState<LifecycleState | "">("");
  const [severityFilter, setSeverityFilter] = useState<Severity | "">("");
  const [q, setQ] = useState("");
  const [range, setRange] = useState<TimeWindow | "">("");
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState(false);
  const [syncRequested, setSyncRequested] = useState(false);
  const syncing = useContext(SentinelSyncing) || syncRequested;
  const [msg, setMsg] = useState<{ tone: "ok" | "error" | "warn"; text: string } | null>(null);

  const list = useLoader(
    () => api.listCases({ status, severity: severityFilter, q, created_within: range, limit: PAGE, offset, sort_by: "incident_time" }),
    [status, severityFilter, q, range, offset],
    (d) => !!d && d.items.some(isProcessing)
  );
  const refreshList = list.refresh;

  // New and updated Sentinel incidents arrive in the background, so keep the list current.
  useEffect(() => {
    const id = window.setInterval(() => void refreshList(), LIST_REFRESH_MS);
    return () => window.clearInterval(id);
  }, [refreshList]);

  function syncNow() {
    setSyncRequested(true);
    void act(async () => {
      const r = await api.syncSentinel();
      if (r.result === "no_incidents") return "Sentinel has no new or updated incidents.";
      return `Sentinel: ${r.new_cases} new, ${r.deduplicated} updated.${r.more_available ? " Older incidents follow on the next sync." : ""}`;
    }).finally(() => setSyncRequested(false));
  }

  async function act(fn: () => Promise<string>) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg({ tone: "ok", text: await fn() });
      await list.refresh();
    } catch (err) {
      setMsg({ tone: "error", text: errorMessage(err, "The request failed.") });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Incidents"
        intro="Newest first. Sentinel incidents arrive automatically, and an incident closed in Sentinel shows as resolved here. Open an incident, or choose Investigate, to run its investigation."
      >
        <button type="button" className="btn-secondary" disabled={busy} onClick={syncNow}>
          Sync with Sentinel
        </button>
      </PageHeader>

      {msg && <div className="mb-4"><Notice tone={msg.tone}>{msg.text}</Notice></div>}

      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label>
          <span className="label">State</span>
          <select className="field" value={status} onChange={(e) => { setOffset(0); setStatus(e.target.value as LifecycleState | ""); }}>
            <option value="">All states</option>
            {(Object.keys(STATE_LABEL) as LifecycleState[]).map((s) => <option key={s} value={s}>{STATE_LABEL[s]}</option>)}
          </select>
        </label>
        <label>
          <span className="label">Severity</span>
          <select className="field" value={severityFilter} onChange={(e) => { setOffset(0); setSeverityFilter(e.target.value as Severity | ""); }}>
            <option value="">All severities</option>
            {(["Critical", "High", "Medium", "Low"] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>
          <span className="label">Created</span>
          <select className="field" value={range} onChange={(e) => { setOffset(0); setRange(e.target.value as TimeWindow | ""); }}>
            <option value="">Any time</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="15d">Last 15 days</option>
            <option value="30d">Last 30 days</option>
          </select>
        </label>
        <label className="min-w-[240px] flex-1">
          <span className="label">Search</span>
          <input className="field" type="search" value={q} placeholder="Title, incident ID, user" onChange={(e) => { setOffset(0); setQ(e.target.value); }} />
        </label>
      </div>

      {list.error && <Notice tone="error">{list.error}</Notice>}
      {(busy || list.loading) && <TopProgress label="Loading incidents from Microsoft Sentinel" />}
      {(list.loading && !list.data) || (syncing && !list.data?.items.length) ? (
        <SkeletonTable rows={8} cols={7} />
      ) : !list.data || list.data.items.length === 0 ? (
        <EmptyState>
          {status || severityFilter || q || range ? "No incidents match these filters." : "No incidents yet. Sentinel incidents appear automatically once Sentinel is configured, or choose Sync with Sentinel."}
        </EmptyState>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr>
                <th className="px-3 py-2 font-bold">Incident</th>
                <th className="px-3 py-2 font-bold">Severity (Sentinel → assessed)</th>
                <th className="px-3 py-2 font-bold">Affected identity</th>
                <th className="px-3 py-2 font-bold">Category</th>
                <th className="px-3 py-2 font-bold">State</th>
                <th className="px-3 py-2 font-bold">Investigation</th>
                <th className="px-3 py-2 font-bold">Incident time / updated</th>
              </tr>
            </thead>
            <tbody>
              {syncing && <SkeletonRows rows={3} cols={7} />}
              {list.data.items.map((c) => (
                <tr key={c.case_id} className="border-b border-line/60 hover:bg-fog/60">
                  <td className="px-3 py-2">
                    <button type="button" className="text-left font-bold text-ink underline-offset-2 hover:underline" onClick={() => onSelectCase(c.case_id)}>
                      {c.title}
                    </button>
                    <div className="flex flex-wrap items-center gap-1.5 text-muted">
                      <Mono>{c.incident_number != null ? `#${c.incident_number} ` : ""}{c.provider_incident_id ?? c.incident_id}</Mono>
                      {c.duplicate_count > 0 && <span>, received {c.duplicate_count + 1} times</span>}
                    </div>
                  </td>
                  <td className="px-3 py-2"><SeverityShift sentinel={c.severity} assessed={c.assessed_severity} /></td>
                  <td className="px-3 py-2">
                    {c.identities[0] ?? c.non_human_identities[0] ? (
                      <>
                        <div className="max-w-[200px] truncate font-mono text-[12.5px]" title={[...c.identities, ...c.non_human_identities].join(", ")}>
                          {c.identities[0] ?? c.non_human_identities[0]}
                        </div>
                        <div className="text-xs text-muted">{c.identities.length ? "User" : "Non-human"}</div>
                      </>
                    ) : <span className="text-muted">None named</span>}
                  </td>
                  <td className="px-3 py-2">{c.incident_type ? c.incident_type.replace(/_/g, " ") : <span className="text-muted">Not triaged</span>}</td>
                  <td className="px-3 py-2"><CaseState c={c} /></td>
                  <td className="px-3 py-2 text-ink-soft">
                    {c.status === "TRIAGE_PENDING" && c.investigation_status === "not_started" ? (
                      <button type="button" className="btn-secondary" disabled={busy} onClick={() => void act(async () => {
                        await api.startInvestigation(c.case_id);
                        return `Investigation started for “${c.title}”.`;
                      })}>
                        Investigate
                      </button>
                    ) : (
                      c.investigation_status.replace("_", " ")
                    )}
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap text-muted">
                    <div>{formatTime(c.incident_time ?? c.created_at)}</div>
                    <div className="text-xs">{formatTime(c.updated_at)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center justify-between px-3 py-2 text-sm text-muted">
            <span>{list.data.total} incident(s)</span>
            <span className="flex gap-2">
              <button type="button" className="btn-secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
              <button type="button" className="btn-secondary" disabled={offset + PAGE >= list.data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
