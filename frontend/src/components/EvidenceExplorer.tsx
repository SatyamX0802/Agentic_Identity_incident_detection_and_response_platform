import { useMemo, useState } from "react";
import type { EvidencePublic, InvestigationReport } from "../types/investigation";
import { RISK_LEVELS, rateEvidence, type EvidenceRisk } from "../lib/evidenceRisk";
import { SeverityBadge, formatTime } from "./ui";

const RISK_ROW: Record<EvidenceRisk, string> = {
  Critical: "border-l-4 border-l-risk-critical bg-risk-critical/[0.07]",
  High: "border-l-4 border-l-risk-high bg-risk-high/[0.06]",
  Medium: "border-l-4 border-l-risk-medium bg-risk-medium/[0.06]",
  Low: "border-l-4 border-l-risk-low bg-risk-low/[0.05]",
};

const shown = (v: unknown) => v !== null && v !== "" && !(Array.isArray(v) && v.length === 0)
  && !(typeof v === "object" && v !== null && Object.keys(v).length === 0);
const text = (v: unknown) => (typeof v === "object" ? JSON.stringify(v, null, 2) : String(v));

/** Searchable evidence table with a detail drawer (Escape or Close returns to the table). Provider data is shown as plain text, never as markup. */
export function EvidenceExplorer({ evidence, report, selected, onSelect }: {
  evidence: EvidencePublic[];
  report: InvestigationReport | null;
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<"" | "collected" | "gap">("");
  const [provider, setProvider] = useState("");
  const [risk, setRisk] = useState<"" | EvidenceRisk | "unrated">("");
  const rated = useMemo(() => rateEvidence(report), [report]);
  const rank = (id: string) => { const r = rated.get(id); return r ? RISK_LEVELS.indexOf(r) : RISK_LEVELS.length; };
  const supporting = new Set(report?.llm.supporting_evidence.map((c) => c.evidence_id));
  const contradicting = new Set(report?.llm.contradicting_evidence.map((c) => c.evidence_id));
  const providers = useMemo(() => [...new Set(evidence.map((e) => e.source_provider))].sort(), [evidence]);
  const needle = q.trim().toLowerCase();
  const rows = evidence.filter((e) =>
    (!status || (status === "collected") === (e.collection_status === "collected"))
    && (!provider || e.source_provider === provider)
    && (!risk || (rated.get(e.evidence_id) ?? "unrated") === risk)
    && (!needle || [e.evidence_id, e.source_provider, e.source_type, ...e.entity_references, JSON.stringify(e.normalized_fields)]
      .some((s) => s.toLowerCase().includes(needle))))
    .sort((a, b) => rank(a.evidence_id) - rank(b.evidence_id));
  const current = evidence.find((e) => e.evidence_id === selected) ?? null;
  const relation = (id: string) => supporting.has(id) ? "Supports the threat" : contradicting.has(id) ? "Against the threat" : null;

  return (
    <div>
      <div className="min-w-0">
        <div className="mb-3 flex flex-wrap gap-2">
          <label className="sr-only" htmlFor="ev-q">Search evidence</label>
          <input id="ev-q" className="field w-60" placeholder="Search ID, source, identity or value" value={q} onChange={(e) => setQ(e.target.value)} />
          <label className="sr-only" htmlFor="ev-provider">Source</label>
          <select id="ev-provider" className="field w-auto" value={provider} onChange={(e) => setProvider(e.target.value)}>
            <option value="">All sources</option>
            {providers.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <label className="sr-only" htmlFor="ev-risk">Rating</label>
          <select id="ev-risk" className="field w-auto" value={risk} onChange={(e) => setRisk(e.target.value as typeof risk)}>
            <option value="">All ratings</option>
            {RISK_LEVELS.map((r) => <option key={r} value={r}>{r}</option>)}
            <option value="unrated">Not assessed</option>
          </select>
          <label className="sr-only" htmlFor="ev-status">Collection status</label>
          <select id="ev-status" className="field w-auto" value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>
            <option value="">Collected and gaps</option>
            <option value="collected">Collected only</option>
            <option value="gap">Gaps only</option>
          </select>
        </div>
        <p className="mb-2 text-xs text-muted">{rows.length} of {evidence.length} records, highest rating first; ratings come from the investigation's signals, citations and IP reputation, and "Not assessed" does not mean safe. Times in your local time zone ({Intl.DateTimeFormat().resolvedOptions().timeZone}).</p>
        {rows.length === 0 ? (
          <p className="text-sm text-muted">{evidence.length ? "No record matches these filters." : "No evidence collected yet."}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="py-1.5 pl-2 pr-3 font-bold">Evidence</th>
                  <th className="py-1.5 pr-3 font-bold">Rating</th>
                  <th className="py-1.5 pr-3 font-bold">Source</th>
                  <th className="py-1.5 pr-3 font-bold">Entity</th>
                  <th className="py-1.5 pr-3 font-bold">Observed</th>
                  <th className="py-1.5 font-bold">Status</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.evidence_id} id={`ev-${e.evidence_id}`}
                      className={`border-b border-line/70 align-top ${selected === e.evidence_id ? "bg-sentinel-wash" : rated.has(e.evidence_id) ? RISK_ROW[rated.get(e.evidence_id)!] : "hover:bg-fog/60"}`}>
                    <td className="py-2 pl-2 pr-3">
                      <button type="button" className="font-mono text-[12px] text-sentinel hover:underline" onClick={() => onSelect(e.evidence_id)}
                              aria-pressed={selected === e.evidence_id}>{e.evidence_id}</button>
                      {relation(e.evidence_id) && <div className="text-xs text-muted">{relation(e.evidence_id)}</div>}
                    </td>
                    <td className="py-2 pr-3">{rated.has(e.evidence_id) ? <SeverityBadge severity={rated.get(e.evidence_id)} /> : <span className="text-xs text-muted">Not assessed</span>}</td>
                    <td className="py-2 pr-3"><div className="break-words">{e.source_type}</div><div className="text-xs text-muted">{e.source_provider}</div></td>
                    <td className="py-2 pr-3 max-w-[200px] truncate" title={e.entity_references.join(", ")}>{e.entity_references[0] ?? "—"}</td>
                    <td className="py-2 pr-3 whitespace-nowrap text-muted">{formatTime(e.event_timestamp)}</td>
                    <td className={`py-2 font-bold ${e.collection_status === "collected" ? "text-ok" : "text-bad"}`}>
                      {e.collection_status === "collected" ? "Collected" : e.collection_status === "missing" ? "Not collected" : "Collection failed"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected && (
      <aside aria-label="Evidence detail" onKeyDown={(e) => e.key === "Escape" && onSelect(null)}
             className="fixed inset-y-0 right-0 z-30 w-[min(440px,100vw)] overflow-y-auto border-l border-line bg-paper p-5 shadow-xl">
        {!current ? (
          <div className="space-y-3 text-sm">
            <button type="button" autoFocus className="float-right text-ink-soft hover:text-ink" onClick={() => onSelect(null)}>Close</button>
            <p className="text-muted">{selected} is not in the current evidence run (it may come from an earlier run).</p>
          </div>
        ) : (
          <div className="space-y-3 text-sm">
            <div className="flex items-start justify-between gap-2">
              <h3 className="font-mono text-[13px] font-bold">{current.evidence_id}</h3>
              <button type="button" autoFocus className="text-sm font-bold text-ink-soft hover:text-ink" onClick={() => onSelect(null)}>Close</button>
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
              <dt className="text-muted">Source</dt><dd>{current.source_provider} · {current.source_type}</dd>
              <dt className="text-muted">Record ID</dt><dd className="break-all font-mono text-[12px]">{current.source_record_id}</dd>
              <dt className="text-muted">Observed</dt><dd>{formatTime(current.event_timestamp)}</dd>
              <dt className="text-muted">Retrieved</dt><dd>{formatTime(current.collection_timestamp)}</dd>
              <dt className="text-muted">Rating</dt><dd>{rated.has(current.evidence_id) ? <SeverityBadge severity={rated.get(current.evidence_id)} /> : "Not assessed"}</dd>
              <dt className="text-muted">Reliability</dt><dd>{current.reliability}</dd>
              <dt className="text-muted">Provenance</dt><dd className="break-all font-mono text-[12px]">{current.provenance}</dd>
              {relation(current.evidence_id) && <><dt className="text-muted">In the report</dt><dd>{relation(current.evidence_id)}</dd></>}
            </dl>
            <div>
              <h4 className="mb-1 font-bold">Fields</h4>
              <dl className="space-y-1.5">
                {Object.entries(current.normalized_fields).filter(([, v]) => shown(v)).map(([k, v]) => (
                  <div key={k}>
                    <dt className="text-xs text-muted">{k}</dt>
                    <dd><pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-[12px]">{text(v)}</pre></dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        )}
      </aside>
      )}
    </div>
  );
}
