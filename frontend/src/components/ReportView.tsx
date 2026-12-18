import type { ReactNode } from "react";
import type { EntityFinding, Finding, InvestigationReport, RecommendationStep } from "../types/investigation";
import { RISK_LEVELS, rateEvidence } from "../lib/evidenceRisk";
import { Hypotheses, MalwareFindings, ThreatIntel } from "./InvestigationWorkspace";
import { SeverityBadge, SeverityShift, formatTime } from "./ui";

const STATUS_TONE: Record<string, string> = {
  SUPPORTED: "text-ok border-ok/40",
  "NOT AVAILABLE": "text-muted border-line",
  "INTEGRATION NOT CONFIGURED": "text-warn border-warn/40",
  "INSUFFICIENT EVIDENCE": "text-warn border-warn/40",
  INCONCLUSIVE: "text-warn border-warn/40",
};

export function EvidenceRefs({ ids, onOpen }: { ids: string[]; onOpen: (id: string) => void }) {
  if (!ids.length) return <span className="text-xs text-muted">no evidence cited</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {ids.map((id) => (
        <button
          key={id}
          type="button"
          onClick={() => onOpen(id)}
          className="rounded border border-sentinel/30 bg-sentinel-wash px-1 font-mono text-[11.5px] text-sentinel hover:border-sentinel"
          title="Show this evidence record"
        >
          {id}
        </button>
      ))}
    </span>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-line pt-3">
      <h3 className="mb-1.5 text-base font-bold text-ink">{title}</h3>
      {children}
    </section>
  );
}

function Findings({ items, onOpen }: { items: Finding[]; onOpen: (id: string) => void }) {
  if (!items.length) return <p className="text-sm text-muted">The report has no entries for this section.</p>;
  return (
    <ul className="space-y-1.5">
      {items.map((f, i) => (
        <li key={i} className="text-sm">
          <span className={`mr-2 inline-flex rounded border px-1 text-[11px] font-bold ${STATUS_TONE[f.status] ?? ""}`}>{f.status}</span>
          {f.statement} <EvidenceRefs ids={f.evidence_ids} onOpen={onOpen} />
        </li>
      ))}
    </ul>
  );
}

function Entities({ items, onOpen, empty }: { items: EntityFinding[]; onOpen: (id: string) => void; empty: string }) {
  if (!items.length) return <p className="text-sm text-muted">{empty}</p>;
  return (
    <ul className="space-y-1">
      {items.map((e, i) => (
        <li key={i} className="text-sm">
          <strong className="font-mono text-[13px]">{e.value}</strong> <span className="text-muted">— {e.role}</span>{" "}
          <EvidenceRefs ids={e.evidence_ids} onOpen={onOpen} />
        </li>
      ))}
    </ul>
  );
}

function Steps({ items, onOpen, empty }: { items: RecommendationStep[]; onOpen: (id: string) => void; empty: string }) {
  if (!items.length) return <p className="text-sm text-muted">{empty}</p>;
  return (
    <ol className="list-decimal space-y-1 pl-5 text-sm">
      {items.map((s, i) => (
        <li key={i}>
          <strong>{s.action}</strong> <span className="text-muted">({s.priority})</span> — {s.rationale}{" "}
          <EvidenceRefs ids={s.evidence_ids} onOpen={onOpen} />
        </li>
      ))}
    </ol>
  );
}

const List = ({ items, empty }: { items: string[]; empty: string }) =>
  items.length ? (
    <ul className="list-disc space-y-0.5 pl-5 text-sm">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>
  ) : (
    <p className="text-sm text-muted">{empty}</p>
  );

export function ReportView({ report, onOpenEvidence }: { report: InvestigationReport; onOpenEvidence: (id: string) => void }) {
  const r = report.llm;
  const f = report.confidence.factors;
  const mi = report.model_information as Record<string, unknown>;
  const usage = (mi.usage ?? {}) as Record<string, unknown>;
  const rated = [...rateEvidence(report).values()];
  const anomalies = (report.analysis?.behavior ?? [])
    .flatMap((b) => (b.anomalies ?? []).filter((x) => x.significance !== "low").map((x) => ({ ...x, user: b.user })))
    .sort((x, y) => (x.significance === "high" ? 0 : 1) - (y.significance === "high" ? 0 : 1));
  const ueba = (report.analysis?.ueba_native ?? []).filter((u) => (u.max_priority ?? 0) >= 7);
  const malware = report.analysis?.malware?.findings ?? [];
  const findings = ([
    ["Suspicious sign-in activity", r.suspicious_signin_activity], ["Authentication", r.authentication_findings],
    ["Privileges and roles", r.privilege_and_role_findings], ["Azure activity", r.azure_activity_findings],
    ["Defender XDR", r.defender_xdr_findings], ["Sentinel", r.sentinel_findings], ["Google Cloud", r.gcp_findings],
  ] as const).filter(([, items]) => items.length);
  return (
    <article className="panel p-5 space-y-4" aria-label="Investigation report">
      <div className="grid gap-3 border-b border-line pb-4 sm:grid-cols-2 xl:grid-cols-4">
        <div>
          <div className="text-sm text-muted">Verdict</div>
          <div className="text-lg font-bold">{r.verdict}</div>
        </div>
        <div>
          <div className="text-sm text-muted">Severity</div>
          <SeverityShift sentinel={report.initial_severity} assessed={r.assessed_severity} />
        </div>
        <div>
          <div className="text-sm text-muted">Classification</div>
          <div className="break-words text-sm font-bold">{r.incident_classification.replace(/_/g, " ")}</div>
        </div>
        <div>
          <div className="text-sm text-muted">Evidence confidence</div>
          <div className="text-lg font-bold">{report.confidence.level}, {report.confidence.score}/100</div>
          <div className="text-xs text-muted">Coverage {f.coverage}/40, corroboration {f.corroboration}/30, agreement {f.agreement}/30</div>
        </div>
      </div>

      <Section title="Executive summary">
        <p className="max-w-[75ch] text-base">{r.executive_summary}</p>
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Recommended next steps">
          <Steps items={r.recommended_next_steps} onOpen={onOpenEvidence} empty="No next steps recommended." />
        </Section>
        <Section title="What you need to decide">
          <List items={r.analyst_decision_requirements} empty="No decision required." />
        </Section>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Explanations, most likely first">
          <Hypotheses items={r.hypotheses ?? []} analysis={null} onOpen={onOpenEvidence} />
        </Section>
        <Section title="IP reputation (Google TI, AbuseIPDB, IPinfo)">
          {report.analysis ? <ThreatIntel a={report.analysis} onOpen={onOpenEvidence} /> : <p className="text-sm text-muted">Not available for this investigation.</p>}
        </Section>
      </div>

      {(anomalies.length > 0 || ueba.length > 0) && (
        <Section title="Behavioural anomalies">
          <ul className="space-y-1 text-sm">
            {anomalies.slice(0, 5).map((x, i) => (
              <li key={i}>
                <strong className="font-mono">{x.user}</strong> {x.dimension}: <strong>{String(x.observed)}</strong>, expected{" "}
                {x.expected || "no history"} ({x.reason}) <EvidenceRefs ids={x.evidence_ids} onOpen={onOpenEvidence} />
              </li>
            ))}
            {ueba.map((u) => (
              <li key={u.identity}>
                <strong className="font-mono">{u.identity}</strong> Sentinel UEBA investigation priority <strong>{u.max_priority}</strong>/10{" "}
                <EvidenceRefs ids={u.evidence_ids.slice(0, 3)} onOpen={onOpenEvidence} />
              </li>
            ))}
          </ul>
          <p className="mt-1 text-xs text-muted">Differences from each identity's own history; not proof of compromise. Full detail under Behaviour (UEBA).</p>
        </Section>
      )}
      {malware.length > 0 && (
        <Section title="Malware-associated findings">
          <MalwareFindings items={malware} onOpen={onOpenEvidence} />
        </Section>
      )}

      {rated.length > 0 && (
        <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
          <span className="font-bold">Rated evidence</span>
          {RISK_LEVELS.map((l) => rated.includes(l) && <span key={l}><SeverityBadge severity={l} /> {rated.filter((v) => v === l).length}</span>)}
          <span className="text-muted">Open the Evidence tab to see each record.</span>
        </p>
      )}

      <h3 className="border-t border-line pt-4 text-lg font-bold">Details</h3>

      <Section title="Correlated signals">
        {report.signals.length ? (
          <ul className="space-y-1 text-sm">
            {report.signals.map((s, i) => (
              <li key={i}>
                <strong className={s.direction === "threat" ? "text-bad" : "text-ok"}>{s.direction === "threat" ? "Threat" : "Benign"}, {s.strength}</strong>{" "}
                {s.statement} <EvidenceRefs ids={s.evidence_ids} onOpen={onOpenEvidence} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted">Code found no known threat or benign pattern in the evidence.</p>
        )}
      </Section>

      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Affected identities">
          <Entities items={r.affected_identities} onOpen={onOpenEvidence} empty="No identities supported by evidence." />
        </Section>
        <Section title="Affected devices">
          <Entities items={r.affected_devices} onOpen={onOpenEvidence} empty="No devices supported by evidence." />
        </Section>
        <Section title="IP addresses and locations">
          <Entities items={r.ip_addresses_and_locations} onOpen={onOpenEvidence} empty="No IP addresses supported by evidence." />
        </Section>
      </div>

      {findings.map(([title, items]) => <Section key={title} title={title}><Findings items={items} onOpen={onOpenEvidence} /></Section>)}
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Evidence supporting the threat">
          {r.supporting_evidence.length ? (
            <ul className="space-y-1 text-sm">
              {r.supporting_evidence.map((c) => (
                <li key={c.evidence_id}>
                  <EvidenceRefs ids={[c.evidence_id]} onOpen={onOpenEvidence} /> {c.explanation}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">None cited.</p>
          )}
        </Section>
        <Section title="Evidence against the threat">
          {r.contradicting_evidence.length ? (
            <ul className="space-y-1 text-sm">
              {r.contradicting_evidence.map((c) => (
                <li key={c.evidence_id}>
                  <EvidenceRefs ids={[c.evidence_id]} onOpen={onOpenEvidence} /> {c.explanation}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">None cited.</p>
          )}
        </Section>
      </div>

      <Section title="Timeline">
        {r.timeline.length ? (
          <ol className="space-y-1 text-sm">
            {r.timeline.map((t, i) => (
              <li key={i} className="grid grid-cols-[170px_1fr] gap-2">
                <time className="text-muted">{formatTime(t.timestamp)}</time>
                <span>
                  {t.event} <EvidenceRefs ids={t.evidence_ids} onOpen={onOpenEvidence} />
                </span>
              </li>
            ))}
          </ol>
        ) : (
          <p className="text-sm text-muted">No timeline could be established from the evidence.</p>
        )}
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Potential blast radius">
          <p className="text-sm">{r.blast_radius.summary}</p>
          {r.blast_radius.potentially_affected.length > 0 && (
            <p className="mt-1 text-sm font-mono">{r.blast_radius.potentially_affected.join(", ")}</p>
          )}
          <EvidenceRefs ids={r.blast_radius.evidence_ids} onOpen={onOpenEvidence} />
        </Section>
        <Section title="Indicators of compromise">
          {r.indicators_of_compromise.length ? (
            <ul className="space-y-1 text-sm">
              {r.indicators_of_compromise.map((i, idx) => (
                <li key={idx}>
                  <span className="text-muted">{i.type}</span> <span className="font-mono">{i.value}</span>{" "}
                  <EvidenceRefs ids={i.evidence_ids} onOpen={onOpenEvidence} />
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">No indicators supported by evidence.</p>
          )}
        </Section>
        <Section title="False-positive assessment">
          <p className="text-sm">
            Likelihood <strong>{r.false_positive_assessment.likelihood}</strong>. {r.false_positive_assessment.rationale}
          </p>
          <EvidenceRefs ids={r.false_positive_assessment.evidence_ids} onOpen={onOpenEvidence} />
        </Section>
        <Section title="Risk assessment">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={r.risk_assessment.level} />
          </div>
          <p className="text-sm">{r.risk_assessment.rationale}</p>
          <EvidenceRefs ids={r.risk_assessment.evidence_ids} onOpen={onOpenEvidence} />
        </Section>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Missing evidence">
          <List items={r.missing_evidence} empty="No gaps reported." />
        </Section>
        <Section title="Limitations">
          <List items={[...r.limitations, ...(report.evidence_package_truncated ? ["Evidence package was truncated before analysis."] : [])]} empty="None reported." />
        </Section>
      </div>

      <Section title="Eradication and recovery">
        <Steps items={r.eradication_and_recovery_steps} onOpen={onOpenEvidence} empty="No eradication or recovery steps recommended." />
      </Section>
      <p className="text-xs text-muted">
        Written by Vertex AI model {String(mi.model)}{mi.model_version ? ` (${String(mi.model_version)})` : ""} in {String(mi.project)} / {String(mi.location)}
        {usage.total_token_count ? `, ${String(usage.total_token_count)} tokens` : ""}, {formatTime(report.generated_at)}. Validated against evidence package{" "}
        <span className="font-mono">{report.evidence_package_sha256.slice(0, 12)}</span>.
      </p>
    </article>
  );
}
