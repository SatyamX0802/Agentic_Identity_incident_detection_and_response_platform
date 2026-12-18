import { useState } from "react";
import { EmptyState, Mono, Notice, PageHeader, SkeletonTable, formatTime, useLoader } from "../components/ui";
import { api } from "../lib/api";

export function EvidencePage({ onSelectCase }: { onSelectCase: (caseId: string) => void }) {
  const [q, setQ] = useState("");
  const [entity, setEntity] = useState("");
  const [status, setStatus] = useState("");
  const [includeSuperseded, setIncludeSuperseded] = useState(false);
  const { data, error, loading } = useLoader(
    () => api.listEvidence({ q, entity, collection_status: status, include_superseded: includeSuperseded, limit: 100 }),
    [q, entity, status, includeSuperseded]
  );

  return (
    <div>
      <PageHeader title="Evidence" intro="Every record collected by the read-only collectors, across all incidents." />
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label className="min-w-[220px] flex-1"><span className="label">Search</span><input className="field" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Evidence ID, provenance or field value" /></label>
        <label><span className="label">Entity</span><input className="field" value={entity} onChange={(e) => setEntity(e.target.value)} placeholder="user, IP or device" /></label>
        <label><span className="label">Collection</span>
          <select className="field" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All</option><option value="collected">Collected</option><option value="missing">Not collected</option><option value="failed">Failed</option>
          </select>
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm"><input type="checkbox" checked={includeSuperseded} onChange={(e) => setIncludeSuperseded(e.target.checked)} /> Include superseded runs</label>
      </div>
      {error && <Notice tone="error">{error}</Notice>}
      {loading && !data ? <SkeletonTable rows={8} cols={5} /> : !data || data.items.length === 0 ? (
        <EmptyState>No evidence matches. Evidence appears once an incident has been processed.</EmptyState>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-line text-muted"><tr>
              <th className="px-3 py-2 font-bold">Evidence</th><th className="px-3 py-2 font-bold">Incident</th><th className="px-3 py-2 font-bold">Source</th>
              <th className="px-3 py-2 font-bold">When</th><th className="px-3 py-2 font-bold">Entities</th><th className="px-3 py-2 font-bold">Collection</th>
            </tr></thead>
            <tbody>
              {data.items.map((ev) => (
                <tr key={ev.evidence_id} className={`border-b border-line/60 align-top ${ev.superseded ? "opacity-60" : ""}`}>
                  <td className="px-3 py-2"><Mono>{ev.evidence_id}</Mono>{ev.superseded && <div className="text-xs text-muted">superseded</div>}</td>
                  <td className="px-3 py-2"><button type="button" className="text-sentinel underline" onClick={() => onSelectCase(ev.case_id)}><Mono>{ev.case_id}</Mono></button></td>
                  <td className="px-3 py-2">{ev.source_provider}<div className="text-muted">{ev.source_type}</div></td>
                  <td className="px-3 py-2 whitespace-nowrap text-muted">{formatTime(ev.event_timestamp)}</td>
                  <td className="px-3 py-2 break-all">{ev.entity_references.join(", ") || "—"}</td>
                  <td className={`px-3 py-2 ${ev.collection_status === "collected" ? "" : "font-bold text-bad"}`}>{ev.collection_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="px-3 py-2 text-sm text-muted">{data.total} record(s){data.total > data.items.length ? `, showing the first ${data.items.length}` : ""}.</p>
        </div>
      )}
    </div>
  );
}
