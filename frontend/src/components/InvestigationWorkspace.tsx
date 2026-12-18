import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { Analysis, Anomaly, Hypothesis, InvestigationReport, MalwareAnalysis, MalwareCategory, Significance } from "../types/investigation";
import { EvidenceRefs } from "./ReportView";
import { formatTime } from "./ui";

type Open = (id: string) => void;
type Tone = "confirmed" | "suspicious" | "potential" | "unknown" | "neutral";

// One visual language for certainty, used on every tab (and explained in the legend).
const TONE: Record<Tone, string> = {
  confirmed: "border-l-4 border-bad bg-bad/[0.04]",
  suspicious: "border-l-4 border-warn bg-synth-wash/50",
  potential: "border-l-4 border-dashed border-sentinel bg-sentinel-wash/40",
  unknown: "border-l-4 border-line bg-fog/60",
  neutral: "border-l-4 border-transparent",
};
const TAG: Record<Tone, string> = {
  confirmed: "bg-bad text-paper",
  suspicious: "bg-warn text-paper",
  potential: "border border-dashed border-sentinel text-sentinel",
  unknown: "bg-fog text-muted",
  neutral: "border border-line text-muted",
};

function Tag({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`inline-flex shrink-0 rounded px-1.5 text-[11.5px] font-bold ${TAG[tone]}`}>{children}</span>;
}

function Row({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <li className={`rounded-r px-3 py-2 text-sm ${TONE[tone]}`}>{children}</li>;
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="text-sm text-muted">{children}</p>;
}

const label = (id: string) => id.split(":").slice(1).join(":");
const words = (s: string) => s.replace(/_/g, " ");

const STANDING = { supported: 0, unresolved: 1, refuted: 2 } as const;

/** Best-supported explanation first: supported, then unresolved, then refuted; ties by net cited evidence. */
export const rankHypotheses = (items: Hypothesis[]) =>
  [...items].sort((a, b) => STANDING[a.status] - STANDING[b.status]
    || (b.supporting_evidence_ids.length - b.contradicting_evidence_ids.length) - (a.supporting_evidence_ids.length - a.contradicting_evidence_ids.length));

export function Hypotheses({ items, analysis, onOpen }: { items: Hypothesis[]; analysis: Analysis | null; onOpen: Open }) {
  if (!items.length) return <Empty>This investigation did not record hypotheses (it was run before they were required).</Empty>;
  const tone = (h: Hypothesis): Tone =>
    h.status === "unresolved" ? "unknown" : h.status === "supported" && h.explanation_type === "malicious" ? "suspicious" : "neutral";
  const rounds = analysis?.follow_up?.history ?? [];
  return (
    <div className="space-y-4">
      <ul className="space-y-2">
        {rankHypotheses(items).map((h, i) => (
          <Row key={i} tone={tone(h)}>
            <div className="flex flex-wrap items-center gap-2">
              {h.status !== "refuted" && <Tag tone={i === 0 ? "confirmed" : "neutral"}>{i === 0 ? "Most likely" : "Less likely"}</Tag>}
              <Tag tone={h.explanation_type === "malicious" ? "suspicious" : "neutral"}>{h.explanation_type}</Tag>
              <Tag tone={tone(h)}>{h.status}</Tag>
            </div>
            <p className={`mt-1 ${h.status === "refuted" ? "text-muted line-through decoration-line" : ""}`}>{h.statement}</p>
            {h.supporting_evidence_ids.length > 0 && <p className="mt-1 text-xs text-muted">For: <EvidenceRefs ids={h.supporting_evidence_ids} onOpen={onOpen} /></p>}
            {h.contradicting_evidence_ids.length > 0 && <p className="mt-1 text-xs text-muted">Against: <EvidenceRefs ids={h.contradicting_evidence_ids} onOpen={onOpen} /></p>}
            {h.checks_needed.length > 0 && <p className="mt-1 text-xs text-muted">Checks asked for: {h.checks_needed.map(words).join(", ")}</p>}
          </Row>
        ))}
      </ul>
      {analysis && <div>
        <h4 className="text-sm font-bold">Follow-up checks</h4>
        {rounds.length === 0 ? (
          <Empty>No follow-up round ran for this case.</Empty>
        ) : (
          rounds.map((r, i) => (
            <p key={i} className="text-sm">
              Round {i + 1}: ran {r.checks_run.map(words).join(", ") || "nothing"} ({r.queries} queries, {r.records} records)
              {r.skipped.length > 0 && <span className="text-warn">; skipped {r.skipped.map((s) => `${words(s.check)} (${s.reason})`).join(", ")}</span>}.
            </p>
          ))
        )}
      </div>}
    </div>
  );
}

function Access({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  if (!a.permissions.length && !a.non_human.length) return <Empty>No permission data was collected for the incident identities.</Empty>;
  return (
    <div className="space-y-5">
      {a.permissions.map((p) => (
        <div key={p.principal}>
          <h4 className="mb-1 font-mono text-sm font-bold">{p.principal}</h4>
          <ul className="space-y-1">
            {p.verified.map((v, i) => (
              <Row key={`v${i}`} tone="neutral">
                <span className="flex flex-wrap items-center gap-2">
                  {v.privileged && <Tag tone="suspicious">privileged</Tag>}
                  <span className="font-bold">{v.name}</span>
                  <span className="text-muted">{words(v.kind)}{v.scope ? ` · ${v.scope}` : ""}{v.via ? ` · through ${v.via}` : ""}</span>
                  {v.activated_until && <Tag tone="neutral">activated until {formatTime(v.activated_until)}</Tag>}
                  <EvidenceRefs ids={[v.evidence_id]} onOpen={onOpen} />
                </span>
              </Row>
            ))}
            {p.potential.map((v, i) => (
              <Row key={`p${i}`} tone="potential">
                <span className="flex flex-wrap items-center gap-2">
                  <Tag tone="potential">eligible, not active</Tag>
                  <span className="font-bold">{v.name}</span>
                  <EvidenceRefs ids={[v.evidence_id]} onOpen={onOpen} />
                </span>
              </Row>
            ))}
            {(p.restrictions ?? []).map((d, i) => (
              <Row key={`d${i}`} tone="neutral">
                <span className="flex flex-wrap items-center gap-2">
                  <Tag tone="neutral">deny assignment</Tag>
                  <span className="font-bold">{d.name}</span>
                  <span className="text-muted">denies {d.actions.join(", ")}{d.scope ? ` · ${d.scope}` : ""}</span>
                  <EvidenceRefs ids={[d.evidence_id]} onOpen={onOpen} />
                </span>
              </Row>
            ))}
            {p.unknown.map((u, i) => <Row key={`u${i}`} tone="unknown"><Tag tone="unknown">not checked</Tag> {u}</Row>)}
          </ul>
        </div>
      ))}
      {a.non_human.length > 0 && (
        <div>
          <h4 className="mb-1 text-sm font-bold">Applications and service principals</h4>
          <ul className="space-y-1">
            {a.non_human.map((n) => (
              <Row key={n.principal} tone={n.findings.length ? "suspicious" : "neutral"}>
                <span className="font-bold">{n.display_name ?? n.principal}</span>{" "}
                <span className="text-muted">{n.identity_kind}{n.multi_tenant ? " · multi-tenant" : ""} · {n.credentials.total} credentials</span>
                <ul className="mt-1 list-disc pl-5">{n.findings.map((f) => <li key={f}>{f}</li>)}</ul>
                <EvidenceRefs ids={n.evidence_ids} onOpen={onOpen} />
              </Row>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

const BOX_W = 176;
const BOX_H = 40;
const COL_GAP = 280;
const ROW_GAP = 62;

function AttackPaths({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  const [selected, setSelected] = useState(0);
  const layout = useMemo(() => {
    // Column = furthest step at which a node appears on any path, so every edge points right.
    const depth = new Map<string, number>();
    for (const p of a.attack_paths) {
      depth.set(p.source, Math.max(depth.get(p.source) ?? 0, 0));
      p.steps.forEach((s, i) => depth.set(s.to, Math.max(depth.get(s.to) ?? 0, i + 1)));
    }
    const nodes = a.graph.nodes.filter((n) => depth.has(n.id));
    const columns = Math.max(...depth.values()) + 1;
    const rows = Array<number>(columns).fill(0);
    const pos = new Map<string, { x: number; y: number }>();
    for (const n of nodes) {
      const col = depth.get(n.id)!;
      pos.set(n.id, { x: 12 + col * COL_GAP, y: 12 + rows[col]++ * ROW_GAP });
    }
    return { nodes, pos, width: 24 + (columns - 1) * COL_GAP + BOX_W, height: Math.max(...rows, 1) * ROW_GAP + 12 };
  }, [a]);
  if (!a.attack_paths.length) {
    return <Empty>No path from an incident identity to privileged access was found in the collected evidence (identity reads that failed are listed under Impact → Unknown).</Empty>;
  }
  const path = a.attack_paths[Math.min(selected, a.attack_paths.length - 1)];
  const key = (e: { from: string; to: string; kind: string }) => `${e.from}|${e.to}|${e.kind}`;
  const onPath = new Set(path.steps.map(key));
  const rightward = (e: { from: string; to: string }) => layout.pos.get(e.to)!.x > layout.pos.get(e.from)!.x;
  // Edges on the selected path are drawn last, on top.
  const edges = a.graph.edges.filter((e) => layout.pos.has(e.from) && layout.pos.has(e.to) && rightward(e))
    .sort((x, y) => Number(onPath.has(key(x))) - Number(onPath.has(key(y))));
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted">Each path shows access the evidence says is reachable. It is not evidence that an attack happened.</p>
      <div className="space-y-3">
        <ol className="flex flex-wrap gap-2" aria-label="Potential paths">
          {a.attack_paths.map((p, i) => (
            <li key={i}>
              <button type="button" onClick={() => setSelected(i)} aria-pressed={i === selected}
                      className={`rounded px-2.5 py-1.5 text-left text-sm ${TONE[p.potential ? "potential" : "suspicious"]} ${i === selected ? "ring-2 ring-ink" : ""}`}>
                <span className="block font-bold">Path {i + 1} → {label(p.target)}</span>
                <span className="text-xs text-muted">{p.steps.length} step(s){p.potential ? ", needs an eligible role to be activated" : ", verified access"}</span>
              </button>
            </li>
          ))}
        </ol>
        <div className="overflow-x-auto rounded border border-line bg-paper">
          <svg width={layout.width} height={layout.height} role="img"
               aria-label={`Identity graph with ${a.attack_paths.length} potential path(s)`}>
            <defs>
              <marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
                <path d="M0,0 L8,4 L0,8 z" fill="currentColor" />
              </marker>
            </defs>
            {edges.map((e, i) => {
              const from = layout.pos.get(e.from)!;
              const to = layout.pos.get(e.to)!;
              const x1 = from.x + BOX_W, y1 = from.y + BOX_H / 2, x2 = to.x, y2 = to.y + BOX_H / 2;
              const active = onPath.has(key(e));
              const mid = (x1 + x2) / 2;
              return (
                <g key={i} className={active ? "text-ink" : "text-line"}>
                  <path d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2 - 2},${y2}`} fill="none" stroke="currentColor"
                        strokeWidth={active ? 2.4 : 1.2} strokeDasharray={e.potential ? "6 4" : undefined} markerEnd="url(#arrow)" />
                  {active && (
                    <text x={mid} y={(y1 + y2) / 2 - 7} textAnchor="middle" className="fill-ink-soft text-[11px]"
                          stroke="#FFFFFF" strokeWidth={4} paintOrder="stroke">
                      {words(e.kind)}{e.detail ? `: ${e.detail}` : ""}
                    </text>
                  )}
                </g>
              );
            })}
            {layout.nodes.map((n) => {
              const p = layout.pos.get(n.id)!;
              const text = n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label;
              return (
                <g key={n.id}>
                  <title>{`${words(n.type)}: ${n.label}`}</title>
                  <rect x={p.x} y={p.y} width={BOX_W} height={BOX_H} rx={5}
                        className={n.critical ? "fill-paper stroke-bad" : "fill-fog stroke-line"} strokeWidth={n.critical ? 2 : 1} />
                  <text x={p.x + 9} y={p.y + 15} className="fill-muted text-[10.5px]">{words(n.type)}{n.critical ? " · privileged" : ""}</text>
                  <text x={p.x + 9} y={p.y + 31} className="fill-ink text-[12.5px] font-bold">{text}</text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>
      <ol className="space-y-1 text-sm">
        {path.steps.map((s, i) => (
          <li key={i}>
            <span className="font-mono">{label(s.from)}</span> <span className="text-muted">{words(s.kind)}{s.detail ? ` (${s.detail})` : ""} →</span>{" "}
            <span className="font-mono">{label(s.to)}</span> <EvidenceRefs ids={[s.evidence_id]} onOpen={onOpen} />
          </li>
        ))}
      </ol>
    </div>
  );
}

function Changes({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  if (!a.persistence.length) return <Empty>No identity or configuration change was found in the evidence window. Audit logs that could not be read are listed under Impact → Unknown.</Empty>;
  return (
    <ul className="space-y-1.5">
      {a.persistence.map((c, i) => (
        <Row key={i} tone="suspicious">
          <span className="flex flex-wrap items-center gap-2">
            <Tag tone="suspicious">{c.status}</Tag>
            <span className="text-muted">{c.time ? formatTime(c.time) : "current state"}</span>
            <span className="font-bold">{c.operation}</span>
          </span>
          <span className="text-muted">{words(c.category)}{c.initiated_by ? ` · by ${c.initiated_by}` : ""}{c.targets.length ? ` · on ${c.targets.join(", ")}` : ""}</span>{" "}
          <EvidenceRefs ids={c.evidence_ids} onOpen={onOpen} />
        </Row>
      ))}
    </ul>
  );
}

export function ThreatIntel({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  if (!a.threat_intel.length) return <Empty>No public IP address in this incident was looked up.</Empty>;
  const tone = (s: string): Tone => (s === "malicious" ? "confirmed" : s === "suspicious" ? "suspicious" : s === "unknown" ? "unknown" : "neutral");
  return (
    <ul className="space-y-1.5">
      {a.threat_intel.map((t) => (
        <Row key={t.ip} tone={tone(t.status)}>
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono font-bold">{t.ip}</span>
            <Tag tone={tone(t.status)}>{t.status}</Tag>
          </span>
          <span className="mt-1 flex flex-wrap gap-2 text-xs">
            <Score name="Google TI" value={t.gti ? `${t.gti.verdict?.replace("VERDICT_", "").toLowerCase() ?? "no verdict"}${t.gti.threat_score != null ? `, score ${t.gti.threat_score}/100` : ""}` : null} />
            <Score name="AbuseIPDB" value={t.abuseipdb ? `${t.abuseipdb.score ?? "?"}/100 confidence, ${t.abuseipdb.reports ?? 0} reports` : null} />
            <Score name="IPinfo" value={t.network ? [t.network.asn, t.network.as_name, t.network.country].filter(Boolean).join(" ") || "no network data" : null} />
          </span>
          {t.unavailable.length > 0 && <span className="block text-xs text-warn">Not available (not clean): {t.unavailable.map(words).join(", ")}</span>}
          <EvidenceRefs ids={t.evidence_ids} onOpen={onOpen} />
        </Row>
      ))}
    </ul>
  );
}

const Score = ({ name, value }: { name: string; value: string | null }) => (
  <span className="rounded border border-line bg-paper px-1.5 py-0.5"><strong>{name}</strong> {value ?? <span className="text-muted">no answer</span>}</span>
);

const SIGNIFICANCE: Record<Significance, Tone> = { high: "suspicious", medium: "potential", low: "neutral" };

function Limits({ items }: { items?: string[] }) {
  if (!items?.length) return null;
  return (
    <details className="mt-1 text-xs text-muted">
      <summary className="cursor-pointer">Limitations ({items.length})</summary>
      <ul className="list-disc pl-5">{items.map((x) => <li key={x}>{x}</li>)}</ul>
    </details>
  );
}

function Anomalies({ items, onOpen }: { items: Anomaly[]; onOpen: Open }) {
  return (
    <div className="mt-2 overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-muted"><tr><th className="pr-2 font-bold">Behaviour</th><th className="pr-2 font-bold">Observed</th>
          <th className="pr-2 font-bold">Expected (history)</th><th className="pr-2 font-bold">Why it differs</th><th className="font-bold">Evidence</th></tr></thead>
        <tbody>
          {items.map((x, i) => (
            <tr key={i} className="border-t border-line/60 align-top">
              <td className="py-1 pr-2"><Tag tone={SIGNIFICANCE[x.significance]}>{x.significance}</Tag> {x.dimension}</td>
              <td className="py-1 pr-2 font-mono font-bold">{String(x.observed)}</td>
              <td className="py-1 pr-2">{x.expected || "—"}</td>
              <td className="py-1 pr-2">{x.reason}</td>
              <td className="py-1"><EvidenceRefs ids={x.evidence_ids} onOpen={onOpen} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Behaviour({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  const native = a.ueba_native ?? [];
  if (!a.behavior.length && !native.length) return <Empty>No baseline or UEBA data was collected (the incident names no identity).</Empty>;
  return (
    <div className="space-y-5">
      <section>
        <h4 className="mb-2 text-sm font-bold">Against each identity's own history</h4>
        {a.behavior.length === 0 && <Empty>No baseline was collected.</Empty>}
        <ul className="space-y-2">
          {a.behavior.map((b) => (
            <Row key={b.user} tone={b.status !== "compared" ? "unknown" : b.anomalies?.length ? "suspicious" : "neutral"}>
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-bold">{b.user}</span>
                {b.kind && <Tag tone="neutral">{words(b.kind)}</Tag>}
                <Tag tone={b.data_quality === "good" ? "neutral" : "unknown"}>data {b.data_quality ?? b.status}</Tag>
              </span>
              <span className="block text-xs text-muted">
                {b.status}: {b.baseline_signins} baseline sign-ins{b.window_days ? ` over ${b.window_days} days` : ""}
                {b.days_with_signins != null ? `, active on ${b.days_with_signins}` : ""}
                {b.coverage != null ? ` (coverage ${Math.round(b.coverage * 100)}%)` : ""}
              </span>
              {b.status === "compared" && (b.anomalies?.length
                ? <Anomalies items={b.anomalies} onOpen={onOpen} />
                : <span className="block">Matches this identity's history.</span>)}
              <Limits items={b.limitations} />
            </Row>
          ))}
        </ul>
      </section>
      <section>
        <h4 className="mb-2 text-sm font-bold">Microsoft Sentinel UEBA</h4>
        {native.length === 0 && <Empty>UEBA was not queried for this investigation.</Empty>}
        <ul className="space-y-2">
          {native.map((u) => (
            <Row key={u.identity} tone={u.status !== "available" ? "unknown" : (u.max_priority ?? 0) >= 7 ? "suspicious" : "neutral"}>
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-bold">{u.identity}</span>
                <Tag tone={u.status === "available" ? "neutral" : "unknown"}>{u.status}</Tag>
                {u.max_priority != null && <span className="text-xs">highest investigation priority <strong>{u.max_priority}</strong>/10</span>}
              </span>
              {Object.keys(u.profile).length > 0 && (
                <span className="block text-xs text-muted">
                  {["JobTitle", "Department", "UserType", "BlastRadius", "RiskLevel", "AssignedRoles"]
                    .filter((k) => u.profile[k]).map((k) => `${words(k.replace(/([a-z])([A-Z])/g, "$1 $2"))}: ${String(u.profile[k])}`).join(" · ")}
                </span>
              )}
              {u.activities.length > 0 && (
                <ul className="mt-1 space-y-1 text-xs">
                  {u.activities.map((x) => (
                    <li key={x.evidence_id}>
                      <strong>{x.priority}</strong> {x.activity} {x.action} {x.source_ip ? `from ${x.source_ip}` : ""}{x.location ? ` (${x.location})` : ""}{" "}
                      {x.insights.map((i) => <Tag key={i} tone="potential">{i.replace(/([a-z])([A-Z])/g, "$1 $2")}</Tag>)}{" "}
                      <EvidenceRefs ids={[x.evidence_id]} onOpen={onOpen} />
                    </li>
                  ))}
                </ul>
              )}
              {u.peers.length > 0 && <span className="block text-xs text-muted">Closest peers: {u.peers.join(", ")}</span>}
              <Limits items={u.limitations} />
            </Row>
          ))}
        </ul>
      </section>
    </div>
  );
}

export const MALWARE_LABEL: Record<MalwareCategory, [string, Tone]> = {
  confirmed_malware_detection: ["Confirmed detection", "confirmed"],
  suspicious_endpoint_activity: ["Suspicious activity", "suspicious"],
  potential_identity_association: ["Potential identity link", "potential"],
  unconfirmed_credential_theft: ["Credential theft not confirmed", "potential"],
  insufficient_evidence: ["Insufficient evidence", "unknown"],
};

export function MalwareFindings({ items, onOpen }: { items: MalwareAnalysis["findings"]; onOpen: Open }) {
  return (
    <ul className="space-y-1.5">
      {items.map((f, i) => (
        <Row key={i} tone={MALWARE_LABEL[f.category][1]}>
          <Tag tone={MALWARE_LABEL[f.category][1]}>{MALWARE_LABEL[f.category][0]}</Tag> {f.statement}{" "}
          <EvidenceRefs ids={f.evidence_ids} onOpen={onOpen} />
        </Row>
      ))}
    </ul>
  );
}

const unix = (n: number | null) => (n ? formatTime(new Date(n * 1000).toISOString()) : "—");

function Malware({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  const m = a.malware;
  if (!m) return <Empty>Not available for this investigation. Run the investigation again to produce it.</Empty>;
  if (m.status === "not_run") return <Empty>Not run: {m.reason}</Empty>;
  return (
    <div className="space-y-4">
      <p className="text-xs text-muted">Run because {m.reasons?.join("; ")}. Confirmed detections are kept apart from potential exposure.</p>
      {m.findings.length ? <MalwareFindings items={m.findings} onOpen={onOpen} />
        : <Empty>No malware-related records were found; that does not prove the endpoints are clean.</Empty>}
      {m.files.length > 0 && (
        <div>
          <h4 className="mb-1 text-sm font-bold">Files (hash lookups only)</h4>
          <ul className="space-y-1 text-sm">
            {m.files.map((f) => (
              <li key={f.hash} className="rounded border border-line px-2 py-1">
                <details>
                  <summary className="cursor-pointer">
                    <strong>{f.names[0] ?? "unnamed file"}</strong> <span className="font-mono text-xs">{f.hash.slice(0, 16)}…</span>{" "}
                    {f.gti ? <Tag tone={f.gti.verdict === "VERDICT_MALICIOUS" ? "confirmed" : f.gti.verdict === "VERDICT_SUSPICIOUS" ? "suspicious" : "neutral"}>
                      Google TI {f.gti.verdict?.replace("VERDICT_", "").toLowerCase() ?? "no verdict"}{f.gti.threat_score != null ? ` ${f.gti.threat_score}/100` : ""}</Tag>
                      : <Tag tone="unknown">not looked up</Tag>}{" "}
                    {f.families.length > 0 && <span className="text-xs">{f.families.join(", ")}</span>}
                  </summary>
                  <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-xs">
                    <dt className="text-muted">SHA</dt><dd className="break-all font-mono">{f.hash}</dd>
                    <dt className="text-muted">Devices</dt><dd>{f.devices.join(", ") || "—"}</dd>
                    <dt className="text-muted">Accounts</dt><dd>{f.accounts.join(", ") || "—"}</dd>
                    {f.gti && <><dt className="text-muted">Engines</dt><dd>{f.gti.malicious ?? "?"} malicious, {f.gti.undetected ?? "?"} undetected</dd>
                      <dt className="text-muted">Last analysed</dt><dd>{unix(f.gti.last_analysis_date)}, first seen {unix(f.gti.first_submission_date)}</dd></>}
                    <dt className="text-muted">Evidence</dt><dd><EvidenceRefs ids={f.evidence_ids} onOpen={onOpen} /></dd>
                  </dl>
                </details>
              </li>
            ))}
          </ul>
        </div>
      )}
      <Limits items={m.limitations} />
    </div>
  );
}

function Timeline({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  const [domain, setDomain] = useState("");
  if (!a.timeline.length) return <Empty>No timestamped activity was collected.</Empty>;
  const domains = [...new Set(a.timeline.map((t) => t.domain))];
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <label className="sr-only" htmlFor="tl-domain">Event type</label>
        <select id="tl-domain" className="field w-auto" value={domain} onChange={(e) => setDomain(e.target.value)}>
          <option value="">All event types</option>
          {domains.map((d) => <option key={d} value={d}>{words(d)}</option>)}
        </select>
        <span className="text-xs text-muted">Event time in your local time zone ({Intl.DateTimeFormat().resolvedOptions().timeZone}).</span>
      </div>
    <ol className="relative space-y-2 border-l-2 border-line pl-4">
      {a.timeline.filter((t) => !domain || t.domain === domain).map((t, i) => (
        <li key={i} className="text-sm">
          <span className="absolute -left-[5px] mt-1.5 h-2 w-2 rounded-full bg-ink-soft" aria-hidden />
          <span className="text-muted">{formatTime(t.time)} · {words(t.domain)}</span>
          <span className="block">{t.summary} <EvidenceRefs ids={t.evidence_ids} onOpen={onOpen} /></span>
          {t.duplicate_of && <span className="text-xs text-muted">Same detection as {t.duplicate_of}; counted once.</span>}
        </li>
      ))}
    </ol>
    </div>
  );
}

const LEVELS: { key: keyof Analysis["blast_levels"]; title: string; tone: Tone; empty: string }[] = [
  { key: "confirmed", title: "Confirmed", tone: "confirmed", empty: "Nothing is named in strong threat evidence." },
  { key: "observed", title: "Observed", tone: "suspicious", empty: "No access or change by incident identities was recorded." },
  { key: "potentially_exposed", title: "Potentially exposed", tone: "potential", empty: "No reachable privileged access was found." },
  { key: "unknown", title: "Unknown", tone: "unknown", empty: "Every source answered." },
  { key: "remediation_dependencies", title: "Affected if contained", tone: "neutral", empty: "No dependency was found." },
];

function Impact({ a, onOpen }: { a: Analysis; onOpen: Open }) {
  return (
    <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-5">
      {LEVELS.map((l) => (
        <section key={l.key} aria-label={l.title}>
          <h4 className="mb-1 flex items-center gap-2 text-sm font-bold"><Tag tone={l.tone}>{a.blast_levels[l.key].length}</Tag>{l.title}</h4>
          {a.blast_levels[l.key].length === 0 ? <Empty>{l.empty}</Empty> : (
            <ul className="space-y-1">
              {a.blast_levels[l.key].map((x) => (
                <Row key={x.entity} tone={l.tone}>
                  <span className="block break-all font-mono text-[12.5px] font-bold">{x.entity}</span>
                  <span className="block text-muted">{x.reason}</span>
                  <EvidenceRefs ids={x.evidence_ids} onOpen={onOpen} />
                </Row>
              ))}
            </ul>
          )}
        </section>
      ))}
    </div>
  );
}

export function InvestigationWorkspace({ report, onOpenEvidence }: { report: InvestigationReport; onOpenEvidence: Open }) {
  const a = report.analysis;
  const hypotheses = report.llm.hypotheses ?? [];
  const [tab, setTab] = useState(0);
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);
  if (!a) {
    return (
      <section className="panel p-5" aria-label="Investigation workspace">
        <h2 className="text-xl font-bold">Investigation workspace</h2>
        <p className="mt-1 text-sm text-muted">Not available for this investigation. Run the investigation again to produce it.</p>
      </section>
    );
  }
  const tabs: { name: string; count: number; body: ReactNode }[] = [
    { name: "Hypotheses", count: hypotheses.length, body: <Hypotheses items={hypotheses} analysis={a} onOpen={onOpenEvidence} /> },
    { name: "Identity and access", count: a.permissions.reduce((n, p) => n + p.verified.length + p.potential.length, 0) + a.non_human.length,
      body: <Access a={a} onOpen={onOpenEvidence} /> },
    { name: "Attack paths", count: a.attack_paths.length, body: <AttackPaths a={a} onOpen={onOpenEvidence} /> },
    { name: "Changes", count: a.persistence.length, body: <Changes a={a} onOpen={onOpenEvidence} /> },
    { name: "Threat intel", count: a.threat_intel.length, body: <ThreatIntel a={a} onOpen={onOpenEvidence} /> },
    { name: "Endpoint and malware", count: a.malware?.findings.length ?? 0, body: <Malware a={a} onOpen={onOpenEvidence} /> },
    { name: "Behaviour (UEBA)", count: a.behavior.reduce((n, b) => n + (b.anomalies?.length ?? 0), 0)
        + (a.ueba_native ?? []).reduce((n, u) => n + u.activities.length, 0), body: <Behaviour a={a} onOpen={onOpenEvidence} /> },
    { name: "Timeline", count: a.timeline.length, body: <Timeline a={a} onOpen={onOpenEvidence} /> },
    { name: "Impact", count: a.blast_levels.confirmed.length + a.blast_levels.potentially_exposed.length, body: <Impact a={a} onOpen={onOpenEvidence} /> },
  ];
  function onKey(e: KeyboardEvent) {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    const next = (tab + step + tabs.length) % tabs.length;
    setTab(next);
    buttons.current[next]?.focus();
  }
  return (
    <section className="panel p-5" aria-label="Investigation workspace">
      <h2 className="text-xl font-bold">Investigation workspace</h2>
      <p className="mt-1 text-sm text-muted">Computed by code from the cited evidence. Select an evidence ID to see the record.</p>
      <p className="mt-2 flex flex-wrap gap-2 text-xs" aria-label="Legend">
        <Tag tone="confirmed">confirmed</Tag><Tag tone="suspicious">suspicious</Tag><Tag tone="potential">potential</Tag><Tag tone="unknown">unknown</Tag>
      </p>
      <div role="tablist" aria-label="Workspace sections" onKeyDown={onKey}
           className="mt-3 flex gap-1 overflow-x-auto border-b border-line">
        {tabs.map((t, i) => (
          <button key={t.name} ref={(el) => { buttons.current[i] = el; }} type="button" role="tab" id={`ws-tab-${i}`}
                  aria-selected={tab === i} aria-controls={`ws-panel-${i}`} tabIndex={tab === i ? 0 : -1} onClick={() => setTab(i)}
                  className={`-mb-px shrink-0 border-b-2 px-3 py-2 text-sm ${tab === i ? "border-ink font-bold text-ink" : "border-transparent text-muted hover:text-ink"}`}>
            {t.name} <span className="text-xs text-muted">{t.count}</span>
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`ws-panel-${tab}`} aria-labelledby={`ws-tab-${tab}`} className="pt-4">
        {tabs[tab].body}
      </div>
    </section>
  );
}
