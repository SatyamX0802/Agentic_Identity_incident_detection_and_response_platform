import type { LifecycleEvent } from "../types/api";
import { STATE_LABEL, formatTime } from "./ui";

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s - m * 60)} s`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m - h * 60} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

const t = (e?: LifecycleEvent) => (e ? new Date(e.timestamp).getTime() : NaN);

/** Key moments of the lifecycle with elapsed times, derived from the recorded transitions. */
export function LifecycleTiming({ events }: { events: LifecycleEvent[] }) {
  if (!events.length) return null;
  const received = events[0];
  const started = [...events].reverse().find((e) => e.new_state === "TRIAGING" || (e.new_state === "INVESTIGATION_PENDING" && e.previous_state !== "COLLECTING_CONTEXT"));
  const afterStart = started ? events.slice(events.indexOf(started)) : [];
  const finished = afterStart.find((e) => ["RECOMMENDATION_READY", "INCONCLUSIVE", "FAILED"].includes(e.new_state));
  const decided = afterStart.find((e) => ["RESOLVED", "PENDING_ANALYST_REVIEW", "INCONCLUSIVE", "FAILED"].includes(e.new_state) && e !== undefined && t(e) >= t(finished));
  const resolved = [...events].reverse().find((e) => e.new_state === "RESOLVED");
  const rows: { label: string; when: LifecycleEvent | undefined; detail: string }[] = [
    { label: "Received", when: received, detail: `by ${received.actor}` },
    { label: "Investigation started", when: started, detail: started ? `by ${started.actor}, ${formatDuration(t(started) - t(received))} after receipt` : "not started yet" },
    { label: "Investigation finished", when: finished, detail: finished && started ? `took ${formatDuration(t(finished) - t(started))}` : "—" },
    { label: resolved ? "Resolved" : "Outcome", when: resolved ?? decided, detail: resolved ? `by ${resolved.actor}, ${formatDuration(t(resolved) - t(received))} after receipt` : decided ? STATE_LABEL[decided.new_state] : "—" },
  ];
  return (
    <dl className="grid gap-3 border-t border-line pt-3 sm:grid-cols-4">
      {rows.map((r) => (
        <div key={r.label}>
          <dt className="text-sm text-muted">{r.label}</dt>
          <dd className="text-sm font-bold">{r.when ? formatTime(r.when.timestamp) : "—"}</dd>
          <dd className="text-xs text-ink-soft">{r.detail}</dd>
        </div>
      ))}
    </dl>
  );
}

export function LifecycleHistory({ events }: { events: LifecycleEvent[] }) {
  const elapsed = new Map(events.map((e, i) => [e.event_id, i === 0 ? null : t(e) - t(events[i - 1])]));
  return (
    <ol className="space-y-0">
      {[...events].reverse().map((e) => (
        <li key={e.event_id} className="grid grid-cols-[110px_minmax(0,1fr)] gap-3 break-words sm:grid-cols-[150px_minmax(0,1fr)] border-b border-line/70 py-2 text-sm last:border-0">
          <div>
            <time className="text-muted" dateTime={e.timestamp}>
              {formatTime(e.timestamp)}
            </time>
            {elapsed.get(e.event_id) != null && (
              <div className="text-xs text-muted">+{formatDuration(elapsed.get(e.event_id) as number)}</div>
            )}
          </div>
          <div>
            <div>
              <span className="text-muted">{e.previous_state ? STATE_LABEL[e.previous_state] : "Created"}</span>
              <span aria-hidden className="mx-1.5 text-muted">›</span>
              <strong className={e.error ? "text-bad" : "text-ink"}>{STATE_LABEL[e.new_state]}</strong>
              <span className="ml-2 text-muted">by {e.actor}</span>
            </div>
            <div className="text-ink-soft">{e.reason}</div>
            {e.error && <div className="text-bad">Error category: {e.error}</div>}
            {e.reference && <div className="text-xs text-muted">Reference <span className="font-mono">{e.reference}</span></div>}
          </div>
        </li>
      ))}
    </ol>
  );
}
