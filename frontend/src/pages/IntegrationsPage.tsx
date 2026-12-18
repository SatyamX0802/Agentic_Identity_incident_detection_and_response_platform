import { useState } from "react";
import { Donut } from "../components/charts";
import { IntegrationBadge, Notice, PageHeader, PageSkeleton, errorMessage, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";
import type { ConnectivityCheckResult, IntegrationStatus, ReadCapability, WriteAccess } from "../types/api";

const CAPABILITY_STATUS: Record<ReadCapability["status"], [string, string]> = {
  available: ["Available", "text-ok"],
  available_empty: ["Available, no data", "text-ok"],
  missing_permission: ["Missing permission", "text-bad"],
  licence_or_feature_unavailable: ["Licence or feature", "text-warn"],
  api_error: ["API error", "text-bad"],
  not_configured: ["Not configured", "text-muted"],
  unknown: ["Unknown", "text-muted"],
};

/** What investigation can read, from the reader app's permissions and one probe per licensed feature. */
function ReadCapabilitiesPanel({ items }: { items: ReadCapability[] }) {
  return (
    <section className="panel p-4" aria-label="Investigation data access">
      <h2 className="text-lg font-bold">Investigation data access</h2>
      {items.some((c) => c.status === "not_configured" && c.resource !== "threat_intel") && (
        <p className="mt-1 text-sm">Set TENANT_ID, CLIENT_ID and CLIENT_SECRET to check Microsoft access.</p>
      )}
      <ul className="mt-2 space-y-1 text-sm">
        {items.map((c) => {
          const [label, tone] = CAPABILITY_STATUS[c.status];
          return (
            <li key={c.id} className="flex flex-wrap gap-x-2">
              <span className={`font-bold ${tone}`}>{label}</span>
              <span>{c.used_for}</span>
              {c.missing.length > 0 && <span className="text-muted">needs {c.missing.join(", ")}</span>}
              {c.detail && <span className="w-full text-xs text-muted">{c.detail}</span>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** Which response actions the executor app may run, from the permissions Microsoft has granted it. */
function WriteAccessPanel({ access }: { access: WriteAccess }) {
  const { executor } = access;
  return (
    <section className="panel p-4" aria-label="Write access">
      <h2 className="text-lg font-bold">Write access</h2>
      <p className="mt-1 text-sm">
        {executor.configured ? <>Executor app <span className="font-mono text-[12.5px]">{executor.client_id}</span>.</> : "No executor app is set."}
      </p>
      {Object.entries(executor.errors).map(([resource, err]) => (
        <p key={resource} className="mt-1 text-sm text-bad">{resource === "graph" ? "Microsoft Graph" : "Defender"}: {err}</p>
      ))}
      {executor.actions.length > 0 && (
        <ul className="mt-2 space-y-1 text-sm">
          {executor.actions.map((a) => (
            <li key={a.action_id} className="flex flex-wrap gap-x-2">
              <span className={`font-bold ${a.allowed ? "text-ok" : a.allowed === null ? "text-muted" : "text-bad"}`}>
                {a.allowed ? "Allowed" : a.allowed === null ? "Unknown" : "Missing"}
              </span>
              <span>{a.action_id.replace(/_/g, " ")}</span>
              {a.missing.length > 0 && <span className="text-muted">needs {a.missing.join(", ")}</span>}
            </li>
          ))}
        </ul>
      )}
      {access.next_steps.length > 0 && (
        <>
          <h3 className="mt-3 text-sm font-bold">To make it work</h3>
          <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm">
            {access.next_steps.map((s) => <li key={s}>{s}</li>)}
          </ol>
        </>
      )}
      <p className="mt-2 text-xs text-muted">{access.note}</p>
    </section>
  );
}

const STATUS_COLOR: Record<IntegrationStatus, string> = {
  CONNECTED: "#2F6B45", "NOT VERIFIED": "#8A5A00", ERROR: "#A3261E", UNAVAILABLE: "#C4581A", "NOT CONFIGURED": "#CBD5E1",
};

export function IntegrationsPage({ isAdmin }: { isAdmin: boolean }) {
  const { data, error, loading, refresh, setData } = useLoader(() => api.getIntegrationHealth(), []);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<ConnectivityCheckResult[] | null>(null);
  const [writeAccess, setWriteAccess] = useState<WriteAccess | null>(null);
  const [readCaps, setReadCaps] = useState<ReadCapability[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  async function check() {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.checkIntegrations();
      setResults(r.results);
      setWriteAccess(r.write_access);
      setReadCaps(r.read_capabilities);
      setData(r.health);
    } catch (err) {
      setMsg(errorMessage(err, "Connectivity check failed."));
    } finally {
      setBusy(false);
    }
  }

  async function syncNow() {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.syncSentinel();
      setMsg(r.result === "no_incidents" ? "Sentinel has no new or updated incidents." : `Sentinel: ${r.new_cases} new, ${r.deduplicated} already known.`);
      await refresh();
    } catch (err) {
      setMsg(errorMessage(err, "Sentinel sync failed."));
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) return <PageSkeleton label="Loading integration status" />;
  if (!data) return <Notice tone="error">{error ?? "Integration status unavailable."}</Notice>;
  const sync = data.sentinel_sync;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Integrations"
        intro="A provider shows Connected only after a real call succeeds. Configured but never called is Not verified."
      >
        {isAdmin && (
          <button type="button" className="btn-primary" disabled={busy} onClick={() => void check()}>
            {busy ? "Checking…" : "Run connectivity check"}
          </button>
        )}
        <button type="button" className="btn-secondary" onClick={() => void refresh()}>Refresh</button>
      </PageHeader>
      {msg && <Notice tone={msg.startsWith("Sentinel:") || msg.startsWith("Sentinel has") ? "ok" : "error"}>{msg}</Notice>}
      {!isAdmin && <Notice>Only administrators can run connectivity checks.</Notice>}
      {readCaps && <ReadCapabilitiesPanel items={readCaps} />}
      {writeAccess && <WriteAccessPanel access={writeAccess} />}

      <section className="panel p-4">
        <h2 className="mb-3 text-lg font-bold">Connection status</h2>
        <div className="max-w-xl">
          <Donut unit="providers" empty="No providers reported."
                 slices={(Object.keys(STATUS_COLOR) as IntegrationStatus[]).map((s) => ({
                   label: s, value: data.providers.filter((p) => p.status === s).length, color: STATUS_COLOR[s] }))} />
        </div>
      </section>

      <section className="panel overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-line text-muted">
            <tr>
              <th className="px-3 py-2 font-bold">Provider</th>
              <th className="px-3 py-2 font-bold">Status</th>
              <th className="px-3 py-2 font-bold">Last success</th>
              <th className="px-3 py-2 font-bold">Last error</th>
            </tr>
          </thead>
          <tbody>
            {data.providers.map((p) => {
              const res = results?.find((r) => r.key === p.key);
              return (
                <tr key={p.key} className="border-b border-line/60 align-top">
                  <td className="px-3 py-2">
                    <div className="font-bold">{p.provider}</div>
                    <div className="text-muted">{p.mode_note}</div>
                  </td>
                  <td className="px-3 py-2"><IntegrationBadge status={p.status} />{res && <div className="mt-1 text-xs text-muted">checked just now</div>}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-muted">{formatTime(p.last_success_at)}</td>
                  <td className="px-3 py-2">
                    {p.last_error ? (
                      <>
                        <div className="font-bold text-bad">{p.last_error_category}</div>
                        <div className="text-ink-soft break-words">{p.last_error}</div>
                      </>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <div className="grid gap-5 lg:grid-cols-2 [&>*]:min-w-0">
        <section className="panel p-4">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="text-lg font-bold">Sentinel synchronization</h2>
            {isAdmin && (
              <button type="button" className="btn-secondary" disabled={busy} onClick={() => void syncNow()}>
                Sync now
              </button>
            )}
          </div>
          <dl className="mt-2 grid grid-cols-[minmax(0,170px)_minmax(0,1fr)] gap-x-2 gap-y-1 text-sm [&>dd]:break-words">
            <dt className="text-muted">Last result</dt><dd className="font-bold">{sync.last_result.replace(/_/g, " ")}</dd>
            <dt className="text-muted">Last attempt</dt><dd>{formatTime(sync.last_attempt_at)}</dd>
            <dt className="text-muted">Last success</dt><dd>{formatTime(sync.last_success_at)}</dd>
            <dt className="text-muted">Cursor</dt><dd className="font-mono text-[12.5px]">{sync.cursor_last_modified_utc ?? "initial lookback window"}</dd>
            <dt className="text-muted">Last counts</dt><dd>{Object.entries(sync.last_counts).map(([k, v]) => `${k.replace(/_/g, " ")} ${v}`).join(", ") || "—"}</dd>
            <dt className="text-muted">Schedule</dt><dd>{sync.poll_interval_seconds ? `automatic, every ${Math.round(sync.poll_interval_seconds / 60)} min (runs when Sentinel is configured)` : "automatic sync is off (SENTINEL_POLL_INTERVAL_SECONDS=0)"}</dd>
            {sync.last_error && (<><dt className="text-muted">Last error</dt><dd className="text-bad">{sync.last_error_category}: {sync.last_error}</dd></>)}
          </dl>
        </section>
        <section className="panel p-4">
          <h2 className="text-lg font-bold">Runtime configuration</h2>
          <dl className="mt-2 grid grid-cols-[minmax(0,170px)_minmax(0,1fr)] gap-x-2 gap-y-1 text-sm [&>dd]:break-words">
            <dt className="text-muted">Vertex AI model</dt><dd className="font-mono text-[12.5px]">{data.vertex_ai_model}</dd>
            <dt className="text-muted">Project / region</dt><dd className="font-mono text-[12.5px]">{data.gcp_project} / {data.vertex_ai_location}</dd>
            <dt className="text-muted">Response mode</dt><dd>Live (approved actions change Microsoft)</dd>
            <dt className="text-muted">Pipeline</dt><dd>{data.pipeline_execution}</dd>
          </dl>
        </section>
      </div>
    </div>
  );
}
