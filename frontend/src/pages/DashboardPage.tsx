import { useState } from "react";
import type { NavSection } from "../components/Layout";
import { BarList, Donut, TrendArea } from "../components/charts";
import { Icon, type IconName } from "../components/Icon";
import {
  IntegrationBadge,
  Notice,
  CaseState,
  PageHeader,
  isProcessing,
  SeverityShift,
  PageSkeleton,
  SkeletonTable,
  formatTime,
  useLoader,
} from "../components/ui";
import { api } from "../lib/api";
import type { CaseSummaryPublic, LifecycleState, TimeWindow } from "../types/api";

interface Props {
  onSelectCase: (caseId: string) => void;
  onNavigate: (section: NavSection) => void;
}

const WINDOWS: { id: TimeWindow; label: string; days: number }[] = [
  { id: "24h", label: "24 hours", days: 2 },
  { id: "7d", label: "7 days", days: 7 },
  { id: "15d", label: "15 days", days: 15 },
  { id: "30d", label: "30 days", days: 30 },
];
const SORTS = [
  { id: "severity", label: "Severity" },
  { id: "priority", label: "Priority" },
  { id: "updated_at", label: "Last activity" },
  { id: "incident_time", label: "Incident time" },
] as const;
const QUEUE_PAGE = 10;
const SEVERITY_COLOR: Record<string, string> = { Critical: "#B3261E", High: "#C4581A", Medium: "#8C7A00", Low: "#3D7A4F" };
const OUTCOME_LABEL: Record<string, string> = {
  verified: "Verified", failed: "Failed", verification_failed: "Verification failed", unknown: "Not confirmed by provider",
};
const words = (s: string) => s.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

/** The next step an analyst takes, read from the incident's lifecycle state (no new logic). */
function nextAction(c: CaseSummaryPublic): string {
  if (c.status === "TRIAGE_PENDING" && c.investigation_status === "not_started") return "Investigate";
  if (isProcessing(c)) return "Wait: processing";
  const map: Partial<Record<LifecycleState, string>> = {
    PENDING_ANALYST_REVIEW: "Review and decide", INCONCLUSIVE: "Review evidence", PENDING_APPROVAL: "Approve or reject",
    APPROVED: "Run approved action", REJECTED: "Review and decide", FAILED: "Retry or resolve", RESOLVED: "None",
  };
  return map[c.status] ?? "Open";
}

export function DashboardPage({ onSelectCase, onNavigate }: Props) {
  const [range, setRange] = useState<TimeWindow>("7d");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<(typeof SORTS)[number]["id"]>("severity");
  const [offset, setOffset] = useState(0);

  // The backend counts incidents waiting in triage as pipeline states; an incident nobody asked to investigate is not running.
  const runningOf = (d: { investigating_incidents: number; not_investigated: number }) => d.investigating_incidents - d.not_investigated;
  const dash = useLoader(() => api.getDashboard(range), [range], (d) => !!d && runningOf(d) > 0);
  const queue = useLoader(
    () => api.listCases({ created_within: range, q, open_only: true, limit: QUEUE_PAGE, offset, sort_by: sort }),
    [range, q, sort, offset],
    (d) => !!d && d.items.some(isProcessing)
  );
  const pending = useLoader(() => api.listApprovals({ status: "pending" }), []);
  const executions = useLoader(() => api.listActions(), []);

  const data = dash.data;
  if (dash.loading && !data) return <PageSkeleton label="Loading overview" />;
  if (!data) return <Notice tone="error">{dash.error ?? "Overview unavailable."}</Notice>;

  const win = WINDOWS.find((w) => w.id === range)!;
  const scope = `Microsoft Sentinel incidents from the last ${win.label}.`;
  const sev = data.severity_distribution;
  const running = runningOf(data);
  const kpis: { label: string; value: number; help: string; go: NavSection; icon: IconName; tone: string }[] = [
    { label: "Open incidents", value: data.open_incidents, help: "Not resolved.", go: "cases", icon: "incidents", tone: "bg-sentinel-wash text-sentinel" },
    { label: "Critical and high", value: (sev.Critical ?? 0) + (sev.High ?? 0), help: "Critical or High, any state.", go: "cases", icon: "alert", tone: "bg-bad/10 text-bad" },
    { label: "Investigations running", value: running, help: "Being triaged or investigated now.", go: "cases", icon: "activity", tone: "bg-sky-100 text-sky-800" },
    { label: "Pending approvals", value: data.pending_approvals, help: "Waiting for a person, not expired.", go: "approvals", icon: "approvals", tone: "bg-synth-wash text-synth" },
    { label: "Verified contained", value: data.verified_contained, help: "A response verified by the provider.", go: "actions", icon: "actions", tone: "bg-ok/10 text-ok" },
  ];
  const syncNote = data.integrations.providers.find((p) => p.key === "microsoft_sentinel")?.status === "NOT CONFIGURED"
    ? "Sentinel is not configured, so no incidents can arrive."
    : data.integrations.sentinel_sync.last_success_at
      ? `Sentinel last synced ${formatTime(data.integrations.sentinel_sync.last_success_at)}.`
      : "No successful Sentinel sync yet.";

  return (
    <div className="space-y-5">
      <PageHeader title="Overview" intro={<>{scope} {syncNote}</>}>
        <div role="radiogroup" aria-label="Time window" className="flex overflow-hidden rounded-md border border-line bg-paper">
          {WINDOWS.map((w) => (
            <button key={w.id} type="button" role="radio" aria-checked={range === w.id}
                    onClick={() => { setRange(w.id); setOffset(0); }}
                    className={`px-3 py-1.5 text-sm font-bold ${range === w.id ? "bg-sentinel text-paper" : "text-ink-soft hover:bg-fog"}`}>
              {w.label}
            </button>
          ))}
        </div>
        <button type="button" className="btn-secondary" onClick={() => void Promise.all([dash.refresh(), queue.refresh(), pending.refresh(), executions.refresh()])}>
          Refresh
        </button>
      </PageHeader>
      {dash.error && <Notice tone="error">Refresh failed, showing the last data: {dash.error}</Notice>}
      <section aria-label="Key figures" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {kpis.map((k) => (
          <button key={k.label} type="button" onClick={() => onNavigate(k.go)}
                  className="panel flex items-start gap-3 px-4 py-3 text-left transition-shadow hover:border-sentinel/50 hover:shadow-md">
            <span className={`grid h-10 w-10 shrink-0 place-items-center rounded-lg ${k.tone}`}><Icon name={k.icon} /></span>
            <span className="min-w-0">
              <span className="block text-sm font-bold text-ink-soft">{k.label}</span>
              <span className="mt-0.5 block text-2xl font-bold tabular-nums">{k.value}</span>
              <span className="mt-0.5 block text-xs text-muted">{k.help}</span>
            </span>
          </button>
        ))}
      </section>

      <section aria-label="Threat analytics" className="grid gap-5 lg:grid-cols-3 [&>*]:min-w-0">
        <div className="panel p-4 lg:col-span-2">
          <h2 className="text-base font-bold">Incidents per day</h2>
          <p className="mb-2 text-xs text-muted">By incident time, UTC days.</p>
          <TrendArea points={data.incident_trend} days={win.days} unit="incidents" />
        </div>
        <div className="panel p-4">
          <h2 className="mb-3 text-base font-bold">Severity</h2>
          <Donut unit="incidents" empty="No incidents in this window."
                 slices={["Critical", "High", "Medium", "Low"].map((s) => ({ label: s, value: sev[s] ?? 0, color: SEVERITY_COLOR[s] }))} />
        </div>
        <div className="panel p-4">
          <h2 className="mb-3 text-base font-bold">Threat categories</h2>
          <BarList unit="incidents" empty="No incident has been triaged in this window."
                   rows={Object.entries(data.incident_categories).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => ({ label: words(k), value: v }))} />
        </div>
        <div className="panel p-4">
          <h2 className="mb-1 text-base font-bold">Identities involved</h2>
          <p className="mb-3 text-xs text-muted">An incident naming both kinds counts in both.</p>
          <BarList unit="incidents" empty="No incidents in this window." rows={[
            { label: "Users", value: data.identity_kinds.human ?? 0 },
            { label: "Service principals and service accounts", value: data.identity_kinds.non_human ?? 0 },
            { label: "No identity named", value: data.identity_kinds.none_named ?? 0, barClass: "bg-muted/50" },
          ]} />
        </div>
        <div className="panel p-4">
          <h2 className="mb-1 text-base font-bold">Response outcomes</h2>
          <p className="mb-3 text-xs text-muted">Response actions on incidents in this window.</p>
          <BarList unit="actions" empty="No response action has run on these incidents."
                   rows={Object.entries(data.response_outcomes).map(([k, v]) => ({
                     label: OUTCOME_LABEL[k] ?? words(k), value: v,
                     barClass: k === "verified" ? "bg-ok" : k === "unknown" ? "bg-warn" : "bg-bad", onSelect: () => onNavigate("actions"),
                   }))} />
        </div>
      </section>

      {(data.behavior_anomaly_count > 0 || data.malware_identity_count > 0) && (
        <section className="grid gap-4 md:grid-cols-2" aria-label="Behaviour and malware indicators">
          {([["Significant behavioural anomalies", data.behavior_anomaly_count, data.behavior_anomaly_incidents],
             ["Malware linked to an identity", data.malware_identity_count, data.malware_identity_incidents]] as const).map(([title, n, items]) => (
            <div key={title} className="panel p-4">
              <h2 className="text-base font-bold">{title} <span className="text-muted">{n}</span></h2>
              {items.length ? (
                <ul className="mt-2 space-y-1 text-sm">
                  {items.slice(0, 5).map((c) => (
                    <li key={c.case_id} className="flex items-center justify-between gap-2">
                      <button type="button" className="truncate text-left text-sentinel hover:underline" onClick={() => onSelectCase(c.case_id)}>{c.title}</button>
                      <SeverityShift sentinel={c.severity} assessed={c.assessed_severity} />
                    </li>
                  ))}
                </ul>
              ) : <p className="mt-1 text-sm text-muted">None in this window.</p>}
            </div>
          ))}
        </section>
      )}

      <section className="panel p-4" aria-label="Priority incident queue">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold">Priority queue</h2>
              <p className="text-sm text-muted">Open incidents in this window. {queue.data ? `${queue.data.total} in total.` : ""}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="sr-only" htmlFor="ov-q">Search incidents</label>
              <input id="ov-q" className="field w-56" placeholder="Search title, ID or identity" value={q}
                     onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
              <label className="sr-only" htmlFor="ov-sort">Sort by</label>
              <select id="ov-sort" className="field w-auto" value={sort} onChange={(e) => { setSort(e.target.value as typeof sort); setOffset(0); }}>
                {SORTS.map((s) => <option key={s.id} value={s.id}>Sort: {s.label}</option>)}
              </select>
            </div>
          </div>
          {queue.error && <div className="mt-3"><Notice tone="error">{queue.error}</Notice></div>}
          {!queue.data ? (
            <div className="mt-3"><SkeletonTable rows={5} cols={7} /></div>
          ) : queue.data.items.length === 0 ? (
            <div className="mt-4 rounded-md border border-dashed border-line px-4 py-8 text-center text-sm text-muted">
              {q ? "No open incident matches this search." : `No open incidents in the last ${win.label}.`}
            </div>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-line text-muted">
                  <tr>
                    <th className="py-2 pr-3 font-bold">Incident</th>
                    <th className="py-2 pr-3 font-bold">Severity (Sentinel → assessed)</th>
                    <th className="py-2 pr-3 font-bold">State</th>
                    <th className="py-2 pr-3 font-bold">Affected identity</th>
                    <th className="py-2 pr-3 font-bold">Category</th>
                    <th className="py-2 pr-3 font-bold">Last activity</th>
                    <th className="py-2 font-bold whitespace-nowrap">Next action</th>
                  </tr>
                </thead>
                <tbody>
                  {queue.data.items.map((c) => {
                    const who = c.identities[0] ?? c.non_human_identities[0];
                    return (
                      <tr key={c.case_id} className="border-b border-line/70 align-top hover:bg-fog/60">
                        <td className="py-2 pr-3">
                          <button type="button" className="text-left font-bold hover:underline" onClick={() => onSelectCase(c.case_id)}>{c.title}</button>
                          <div className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">
                            {c.incident_number != null ? `Sentinel #${c.incident_number}` : c.case_id}
                          </div>
                        </td>
                        <td className="py-2 pr-3"><SeverityShift sentinel={c.severity} assessed={c.assessed_severity} /></td>
                        <td className="py-2 pr-3"><CaseState c={c} /></td>
                        <td className="py-2 pr-3">
                          {who ? (
                            <>
                              <div className="max-w-[220px] truncate font-mono text-[12.5px]" title={who}>{who}</div>
                              <div className="text-xs text-muted">{c.identities.length ? "User" : "Non-human"}</div>
                            </>
                          ) : <span className="text-muted">None named</span>}
                        </td>
                        <td className="py-2 pr-3">{c.incident_type ? words(c.incident_type) : <span className="text-muted">Not triaged</span>}</td>
                        <td className="py-2 pr-3 whitespace-nowrap text-muted">{formatTime(c.updated_at)}</td>
                        <td className="py-2">
                          <button type="button" className="whitespace-nowrap text-sm font-bold text-sentinel hover:underline" onClick={() => onSelectCase(c.case_id)}>
                            {nextAction(c)}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {queue.data.total > QUEUE_PAGE && (
                <div className="mt-3 flex items-center justify-between text-sm">
                  <span className="text-muted">{offset + 1}–{Math.min(offset + QUEUE_PAGE, queue.data.total)} of {queue.data.total}</span>
                  <span className="flex gap-2">
                    <button type="button" className="btn-secondary" disabled={offset === 0} onClick={() => setOffset(offset - QUEUE_PAGE)}>Previous</button>
                    <button type="button" className="btn-secondary" disabled={offset + QUEUE_PAGE >= queue.data.total} onClick={() => setOffset(offset + QUEUE_PAGE)}>Next</button>
                  </span>
                </div>
              )}
            </div>
          )}
      </section>

      <div className="grid gap-5 lg:grid-cols-3 [&>*]:min-w-0">
          <section className="panel p-4" aria-label="Investigation activity">
            <h2 className="text-lg font-bold">Investigation activity</h2>
            <dl className="mt-2 space-y-1.5 text-sm">
              {[
                ["Running now", running],
                ["Not investigated yet", data.not_investigated],
                ["Need an analyst decision", data.pending_review],
                ["Inconclusive: need more evidence", data.inconclusive_incidents],
                ["Failed", data.failed_investigations],
              ].map(([label, n]) => (
                <div key={label} className="flex justify-between gap-3">
                  <dt className="text-ink-soft">{label}</dt>
                  <dd className={`font-bold tabular-nums ${label === "Failed" && Number(n) > 0 ? "text-bad" : ""}`}>{n}</dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="panel p-4" aria-label="Approvals and response">
            <div className="flex items-baseline justify-between">
              <h2 className="text-lg font-bold">Approvals and response</h2>
              <button type="button" className="text-sm font-bold text-sentinel hover:underline" onClick={() => onNavigate("approvals")}>Open queue</button>
            </div>
            {pending.data && pending.data.items.length > 0 ? (
              <ul className="mt-2 space-y-1.5 text-sm">
                {pending.data.items.slice(0, 4).map((a) => (
                  <li key={a.approval_id}>
                    <button type="button" className="text-left hover:underline" onClick={() => onSelectCase(a.case_id)}>
                      <strong>{words(a.action_id)}</strong> on <span className="font-mono text-[12.5px]">{a.target_id}</span>
                    </button>
                    <div className="text-xs text-muted">{a.case_title}</div>
                  </li>
                ))}
              </ul>
            ) : <p className="mt-2 text-sm text-muted">{pending.data ? "No approval is waiting." : pending.error ?? "Loading…"}</p>}
            <h3 className="mt-4 text-sm font-bold">Recent response actions</h3>
            {executions.data && executions.data.items.length > 0 ? (
              <ul className="mt-1.5 space-y-1.5 text-sm">
                {executions.data.items.slice(0, 4).map((x) => (
                  <li key={x.execution_id} className="flex justify-between gap-3">
                    <button type="button" className="min-w-0 truncate text-left hover:underline" onClick={() => onSelectCase(x.case_id)}>
                      {words(x.action_id)}
                    </button>
                    <span className={`shrink-0 font-bold ${x.status === "verified" ? "text-ok" : x.status === "unknown" ? "text-warn" : "text-bad"}`}>
                      {OUTCOME_LABEL[x.status] ?? words(x.status)}
                    </span>
                  </li>
                ))}
              </ul>
            ) : <p className="mt-1.5 text-sm text-muted">{executions.data ? "No response action has run." : executions.error ?? "Loading…"}</p>}
          </section>
        <div className="panel p-4">
          <div className="mb-2 flex items-baseline justify-between">
            <h2 className="text-base font-bold">Integration health</h2>
            <button type="button" className="text-sm font-bold text-sentinel hover:underline" onClick={() => onNavigate("integrations")}>Check now</button>
          </div>
          <ul className="space-y-1.5 text-sm">
            {data.integrations.providers.filter((p) => p.key !== "sentinel_webhook").map((p) => (
              <li key={p.key} className="flex items-start justify-between gap-2">
                <span className="min-w-0">
                  <span className="block truncate" title={p.provider}>{p.provider.split(" (")[0]}</span>
                  {p.last_success_at && <span className="block text-xs text-muted">Last success {formatTime(p.last_success_at)}</span>}
                </span>
                <IntegrationBadge status={p.status} />
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">"Not verified" means configured but not yet checked; run the check to confirm access.</p>
        </div>
      </div>

    </div>
  );
}
