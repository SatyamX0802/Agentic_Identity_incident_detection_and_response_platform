import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../lib/api";
import type { IntegrationStatus, LifecycleState, Severity } from "../types/api";

export const STATE_LABEL: Record<LifecycleState, string> = {
  RECEIVED: "Received",
  NORMALIZING: "Normalizing",
  TRIAGE_PENDING: "Triage pending",
  TRIAGING: "Triaging",
  CONTEXT_COLLECTION_PENDING: "Collection pending",
  COLLECTING_CONTEXT: "Collecting evidence",
  INVESTIGATION_PENDING: "Investigation pending",
  INVESTIGATING: "Investigating",
  INVESTIGATION_VALIDATION: "Validating report",
  RISK_ASSESSMENT: "Assessing risk",
  POLICY_EVALUATION: "Evaluating policy",
  RECOMMENDATION_READY: "Recommendation ready",
  PENDING_ANALYST_REVIEW: "Needs analyst review",
  PENDING_APPROVAL: "Awaiting approval",
  APPROVED: "Approved",
  REJECTED: "Rejected",
  RESPONSE_PENDING: "Response pending",
  VERIFYING: "Verifying",
  RESOLVED: "Resolved",
  FAILED: "Failed",
  INCONCLUSIVE: "Inconclusive",
};

export const PIPELINE_STATES = new Set<LifecycleState>([
  "RECEIVED", "NORMALIZING", "TRIAGE_PENDING", "TRIAGING", "CONTEXT_COLLECTION_PENDING", "COLLECTING_CONTEXT",
  "INVESTIGATION_PENDING", "INVESTIGATING", "INVESTIGATION_VALIDATION", "RISK_ASSESSMENT", "POLICY_EVALUATION",
]);

/** True while automated work is queued or running (not for incidents nobody has asked to investigate). */
export function isProcessing(c: { status: LifecycleState; investigation_status: string }): boolean {
  if (c.investigation_status === "queued" || c.investigation_status === "running") return true;
  if (c.status === "TRIAGE_PENDING" && c.investigation_status === "not_started") return false;
  return PIPELINE_STATES.has(c.status);
}

export function CaseState({ c }: { c: { status: LifecycleState; investigation_status: string } }) {
  if (c.status === "TRIAGE_PENDING" && c.investigation_status === "not_started") {
    return <span className="text-sm font-bold text-ink-soft">Not investigated</span>;
  }
  return <StateLabel state={c.status} live={isProcessing(c)} />;
}

export function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.category ? `${err.message} (${err.category})` : err.message;
  return fallback;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return <span className="font-mono text-[12.5px]" title={title}>{children}</span>;
}


const SEVERITY_STYLE: Record<string, string> = {
  Critical: "text-risk-critical border-risk-critical",
  High: "text-risk-high border-risk-high",
  Medium: "text-risk-medium border-risk-medium",
  Low: "text-risk-low border-risk-low",
};

/** Sentinel's severity and, once an investigation completes, the severity AIIR assessed. */
export function SeverityShift({ sentinel, assessed }: { sentinel: Severity | string; assessed: Severity | string | null | undefined }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
      <span className="text-xs text-muted">Sentinel</span>
      <SeverityBadge severity={sentinel} />
      {assessed && <><span aria-hidden className="text-muted">→</span><span className="text-xs text-muted">Assessed</span><SeverityBadge severity={assessed} /></>}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | string | null | undefined }) {
  if (!severity) return <span className="text-muted">—</span>;
  return (
    <span className={`inline-flex items-center gap-1 text-sm font-bold ${SEVERITY_STYLE[severity] ?? "text-muted"}`}>
      <span aria-hidden className={`inline-block h-2 w-2 rounded-full border-2 ${SEVERITY_STYLE[severity] ?? ""}`} />
      {severity}
    </span>
  );
}

export function StateLabel({ state, live }: { state: LifecycleState; live?: boolean }) {
  const pulsing = live ?? PIPELINE_STATES.has(state);
  const tone =
    state === "RESOLVED"
      ? "text-ok"
      : state === "FAILED"
        ? "text-bad"
        : state === "PENDING_APPROVAL" || state === "PENDING_ANALYST_REVIEW" || state === "INCONCLUSIVE"
          ? "text-warn"
          : PIPELINE_STATES.has(state)
            ? "text-sentinel"
            : "text-ink";
  return (
    <span className={`inline-flex items-center gap-1.5 font-bold text-sm ${tone}`}>
      {pulsing && <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-sentinel rail-live" />}
      {STATE_LABEL[state] ?? state}
    </span>
  );
}

const INTEGRATION_TONE: Record<IntegrationStatus, string> = {
  CONNECTED: "text-ok border-ok/40 bg-ok/5",
  "NOT VERIFIED": "text-warn border-warn/40 bg-synth-wash/60",
  "NOT CONFIGURED": "text-muted border-line bg-fog",
  ERROR: "text-bad border-bad/40 bg-bad/5",
  UNAVAILABLE: "text-bad border-bad/40 bg-bad/5",
};

export function IntegrationBadge({ status }: { status: IntegrationStatus }) {
  return (
    <span className={`inline-flex rounded border px-1.5 py-0.5 text-xs font-bold whitespace-nowrap ${INTEGRATION_TONE[status]}`}>
      {status}
    </span>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "error" | "warn" | "ok"; children: ReactNode }) {
  const styles = {
    info: "border-sentinel/30 bg-sentinel-wash text-ink",
    error: "border-bad/40 bg-bad/5 text-bad",
    warn: "border-warn/40 bg-synth-wash text-ink",
    ok: "border-ok/40 bg-ok/5 text-ok",
  }[tone];
  return (
    <div role={tone === "error" ? "alert" : "status"} className={`rounded border px-3 py-2 text-sm ${styles}`}>
      {children}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="panel px-4 py-8 text-center text-sm text-muted">
      <svg viewBox="0 0 64 64" className="mx-auto mb-3 h-14 w-14" aria-hidden>
        <circle cx="32" cy="32" r="30" fill="#EEF0FD" />
        <path d="M32 14l14 5v11c0 9-6 16-14 19-8-3-14-10-14-19V19z" fill="#FFFFFF" stroke="#4338CA" strokeWidth="2.5" strokeLinejoin="round" />
        <path d="M26 32l4.5 4.5L39 28" fill="none" stroke="#4338CA" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      {children}
    </div>
  );
}

export function PageHeader({ title, children, intro }: { title: string; intro?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div className="max-w-[70ch]">
        <h1 className="text-2xl font-bold text-ink">{title}</h1>
        {intro && <p className="mt-1 text-sm text-muted">{intro}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}

/** Load data from the backend, with optional polling while `pollWhile` is true. */
export function useLoader<T>(load: () => Promise<T>, deps: unknown[], pollWhile?: (data: T | null) => boolean) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const loadRef = useRef(load);
  loadRef.current = load;

  const refresh = useCallback(async () => {
    try {
      const result = await loadRef.current();
      setData(result);
      setError(null);
    } catch (err) {
      setError(errorMessage(err, "Could not load data from the server."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const shouldPoll = pollWhile ? pollWhile(data) : false;
  useEffect(() => {
    if (!shouldPoll) return;
    const id = window.setInterval(() => void refresh(), 2500);
    return () => window.clearInterval(id);
  }, [shouldPoll, refresh]);

  return { data, error, loading, refresh, setData };
}

/** Grey placeholder rows shown while a table loads, so the layout does not jump when data arrives. */
export function SkeletonTable({ rows, cols }: { rows: number; cols: number }) {
  return (
    <div className="panel overflow-hidden" role="status" aria-label="Loading">
      <div className="flex gap-4 border-b border-line px-3 py-2.5">
        {Array.from({ length: cols }, (_, c) => <span key={c} className="skeleton h-3 flex-1" />)}
      </div>
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} className="flex items-center gap-4 border-b border-line/60 px-3 py-3">
          {Array.from({ length: cols }, (_, c) => (
            <span key={c} className={`skeleton flex-1 ${c === 0 ? "h-4" : "h-3"}`} style={{ maxWidth: c === 0 ? "none" : `${60 + ((r + c) % 3) * 15}%` }} />
          ))}
        </div>
      ))}
    </div>
  );
}

/** Placeholder table rows inside an existing table, e.g. for incidents still arriving from Sentinel. */
export function SkeletonRows({ rows, cols }: { rows: number; cols: number }) {
  return (
    <>
      {Array.from({ length: rows }, (_, r) => (
        <tr key={r} className="border-b border-line/60" aria-hidden>
          {Array.from({ length: cols }, (_, c) => (
            <td key={c} className="px-3 py-3">
              <span className={`skeleton block ${c === 0 ? "h-4 w-4/5" : "h-3"}`} style={c ? { width: `${55 + ((r + c) % 3) * 15}%` } : undefined} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

/** Page-shaped placeholder (heading, tiles, table) shown until a page's first data arrives. */
export function PageSkeleton({ label }: { label: string }) {
  return (
    <div role="status" aria-label={label}>
      <span className="skeleton mb-2 block h-7 w-56" />
      <span className="skeleton mb-6 block h-3 w-96 max-w-full" />
      <div className="mb-5 grid grid-cols-2 gap-4 lg:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <div key={i} className="panel p-4"><span className="skeleton mb-3 block h-3 w-1/2" /><span className="skeleton block h-7 w-1/3" /></div>
        ))}
      </div>
      <SkeletonTable rows={6} cols={5} />
    </div>
  );
}

/** Whole-application placeholder (dark navigation and a page) while the session is being checked. */
export function AppSkeleton() {
  return (
    <div className="min-h-screen md:flex">
      <aside className="border-b border-night-line bg-night px-4 py-4 md:h-screen md:w-60 md:shrink-0 md:border-b-0 md:border-r" aria-hidden>
        <div className="mb-6 text-lg font-bold text-paper">AIIR</div>
        {Array.from({ length: 7 }, (_, i) => <span key={i} className="mb-3 hidden h-4 rounded bg-night-soft md:block" style={{ width: `${60 + (i % 3) * 12}%` }} />)}
      </aside>
      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 md:px-8"><PageSkeleton label="Loading the application" /></main>
    </div>
  );
}

/** Thin moving bar across the top of the window while data is being fetched. */
export function TopProgress({ label }: { label: string }) {
  return <div className="top-progress" role="progressbar" aria-label={label} />;
}
