/** Overview charts. Every value is also printed as text, so colour is never the only cue. */

export interface BarRow {
  label: string;
  value: number;
  barClass?: string;
  onSelect?: () => void;
}

export function BarList({ rows, unit, empty }: { rows: BarRow[]; unit: string; empty: string }) {
  const max = Math.max(0, ...rows.map((r) => r.value));
  if (max === 0) return <p className="text-sm text-muted">{empty}</p>;
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => {
        const body = (
          <>
            <span className="flex justify-between gap-3 text-sm">
              <span className="truncate">{r.label}</span>
              <span className="font-bold tabular-nums">{r.value}</span>
            </span>
            <span className="mt-1 block h-2.5 rounded-full bg-fog" aria-hidden>
              <span className={`block h-2.5 rounded-full ${r.barClass ?? "bg-gradient-to-r from-sentinel/70 to-sentinel"}`}
                    style={{ width: `${Math.max(2, (r.value / max) * 100)}%` }} />
            </span>
          </>
        );
        return (
          <li key={r.label} title={`${r.label}: ${r.value} ${unit}`}>
            {r.onSelect ? (
              <button type="button" onClick={r.onSelect} className="block w-full rounded text-left hover:bg-fog/70">{body}</button>
            ) : body}
          </li>
        );
      })}
    </ul>
  );
}

/** Daily counts from `days` days ago to today (UTC) as a line with a shaded area; days without incidents are real zeros. */
export function TrendArea({ points, days, unit }: { points: { date: string; count: number }[]; days: number; unit: string }) {
  const counts = new Map(points.map((p) => [p.date, p.count]));
  const today = new Date();
  const series = Array.from({ length: days }, (_, i) => {
    const d = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - (days - 1 - i)));
    const date = d.toISOString().slice(0, 10);
    return { date, count: counts.get(date) ?? 0 };
  });
  const max = Math.max(1, ...series.map((s) => s.count));
  const [w, h, top, left] = [800, 170, 12, 28];
  const x = (i: number) => left + (series.length === 1 ? (w - left) / 2 : (i / (series.length - 1)) * (w - left - 8));
  const y = (v: number) => top + (1 - v / max) * (h - top);
  const line = series.map((s, i) => `${i ? "L" : "M"}${x(i)},${y(s.count)}`).join(" ");
  const label = (s: string) => new Date(`${s}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
  const ticks = [0, Math.round(max / 2), max].filter((v, i, a) => a.indexOf(v) === i);
  const total = series.reduce((n, s) => n + s.count, 0);
  return (
    <figure>
      <svg viewBox={`0 0 ${w} ${h + 24}`} className="h-48 w-full" role="img" aria-label={`${total} incidents over ${days} days, at most ${max} in a day`}>
        <defs>
          <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#4338CA" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#4338CA" stopOpacity="0" />
          </linearGradient>
        </defs>
        {ticks.map((v) => (
          <g key={v}>
            <line x1={left} x2={w} y1={y(v)} y2={y(v)} stroke="#E1E5EC" strokeDasharray={v ? "3 4" : undefined} />
            <text x={left - 8} y={y(v) + 4} fontSize="12" fill="#5B6474" textAnchor="end">{v}</text>
          </g>
        ))}
        <path d={`${line} L${x(series.length - 1)},${y(0)} L${x(0)},${y(0)} Z`} fill="url(#trend-fill)" />
        <path d={line} fill="none" stroke="#4338CA" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
        {series.map((s, i) => (
          <g key={s.date} className="group">
            <title>{`${label(s.date)}: ${s.count} ${unit}`}</title>
            <rect x={x(i) - (w - left) / series.length / 2} y={0} width={(w - left) / series.length} height={h} fill="transparent" />
            <circle cx={x(i)} cy={y(s.count)} r={s.count ? 4.5 : 0} fill="#FFFFFF" stroke="#4338CA" strokeWidth="2.5"
                    className="group-hover:[r:6]" />
          </g>
        ))}
        {[0, Math.floor((series.length - 1) / 2), series.length - 1].filter((v, i, a) => a.indexOf(v) === i).map((i) => (
          <text key={i} x={x(i)} y={h + 18} fontSize="12" fill="#5B6474"
                textAnchor={i === 0 ? "start" : i === series.length - 1 ? "end" : "middle"}>{label(series[i].date)}</text>
        ))}
      </svg>
      <table className="sr-only">
        <caption>Incidents per day (UTC)</caption>
        <tbody>{series.map((s) => <tr key={s.date}><th>{s.date}</th><td>{s.count}</td></tr>)}</tbody>
      </table>
    </figure>
  );
}

export interface DonutSlice {
  label: string;
  value: number;
  color: string;
}

/** Parts of a whole as a ring with the total in the middle and a labelled legend beside it. */
export function Donut({ slices, unit, empty }: { slices: DonutSlice[]; unit: string; empty: string }) {
  const total = slices.reduce((n, s) => n + s.value, 0);
  if (!total) return <p className="text-sm text-muted">{empty}</p>;
  const r = 52;
  const c = 2 * Math.PI * r;
  const gap = slices.filter((s) => s.value).length > 1 ? 3 : 0;
  let offset = 0;
  return (
    <div className="flex flex-wrap items-center gap-6">
      <svg viewBox="0 0 140 140" className="h-36 w-36 shrink-0 -rotate-90" role="img"
           aria-label={slices.map((s) => `${s.label} ${s.value}`).join(", ")}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="#F3F5F9" strokeWidth="18" />
        {slices.filter((s) => s.value).map((s) => {
          const len = (s.value / total) * c;
          const seg = (
            <circle key={s.label} cx="70" cy="70" r={r} fill="none" stroke={s.color} strokeWidth="18"
                    strokeDasharray={`${Math.max(0, len - gap)} ${c}`} strokeDashoffset={-offset}>
              <title>{`${s.label}: ${s.value} ${unit}`}</title>
            </circle>
          );
          offset += len;
          return seg;
        })}
        <text x="70" y="70" transform="rotate(90 70 70)" textAnchor="middle" dominantBaseline="central" fontSize="26" fontWeight="700" fill="#111827">{total}</text>
      </svg>
      <ul className="min-w-[140px] flex-1 space-y-1.5 text-sm">
        {slices.map((s) => (
          <li key={s.label} className="flex items-center gap-2">
            <span aria-hidden className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: s.color }} />
            <span className="flex-1">{s.label}</span>
            <span className="font-bold tabular-nums">{s.value}</span>
            <span className="w-10 text-right text-xs text-muted tabular-nums">{Math.round((s.value / total) * 100)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
