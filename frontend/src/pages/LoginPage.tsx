import { useState, type FormEvent } from "react";
import { Notice, errorMessage } from "../components/ui";
import { api } from "../lib/api";
import type { AuthSessionResponse } from "../types/api";

/** Original illustration of the incident flow: Sentinel → evidence → Vertex AI → analyst decision. */
function FlowIllustration() {
  const steps = [
    { x: 30, label: "Sentinel", sub: "incident" },
    { x: 150, label: "Evidence", sub: "read-only" },
    { x: 270, label: "Vertex AI", sub: "report" },
    { x: 390, label: "Analyst", sub: "decision" },
  ];
  return (
    <svg viewBox="0 0 460 170" role="img" aria-labelledby="flow-title" className="w-full max-w-[460px]">
      <title id="flow-title">An incident moves from Microsoft Sentinel to evidence collection, a Vertex AI report and an analyst decision.</title>
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0 0 L10 5 L0 10 z" fill="#64748B" />
        </marker>
      </defs>
      <line x1="30" y1="60" x2="390" y2="60" stroke="#273449" strokeWidth="2" />
      {steps.slice(0, 3).map((s) => (
        <line key={s.x} x1={s.x + 22} y1="60" x2={s.x + 96} y2="60" stroke="#64748B" strokeWidth="2" markerEnd="url(#arrow)" />
      ))}
      {steps.map((s, i) => (
        <g key={s.label}>
          <circle cx={s.x} cy="60" r="20" fill={i === 0 ? "#6366F1" : i === 3 ? "#2F855A" : "#334155"} stroke="#0F172A" strokeWidth="2" />
          {i === 0 && <path d={`M${s.x - 8} 52 h16 v12 l-8 5 l-8 -5 z`} fill="none" stroke="#FFFFFF" strokeWidth="1.8" />}
          {i === 1 && (
            <g fill="none" stroke="#FFFFFF" strokeWidth="1.8">
              <rect x={s.x - 8} y="50" width="16" height="20" rx="2" />
              <line x1={s.x - 4} y1="56" x2={s.x + 4} y2="56" />
              <line x1={s.x - 4} y1="61" x2={s.x + 4} y2="61" />
              <line x1={s.x - 4} y1="66" x2={s.x + 1} y2="66" />
            </g>
          )}
          {i === 2 && (
            <g fill="#FFFFFF">
              <path d={`M${s.x} 48 l3 9 l9 3 l-9 3 l-3 9 l-3 -9 l-9 -3 l9 -3 z`} />
            </g>
          )}
          {i === 3 && <path d={`M${s.x - 8} 60 l5 6 l11 -12`} fill="none" stroke="#FFFFFF" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />}
          <text x={s.x} y="102" textAnchor="middle" fill="#F8FAFC" fontSize="14" fontWeight="700">{s.label}</text>
          <text x={s.x} y="120" textAnchor="middle" fill="#94A3B8" fontSize="12">{s.sub}</text>
        </g>
      ))}
      <path d="M390 130 q0 22 -24 22 h-312 q-24 0 -24 -22" fill="none" stroke="#475569" strokeWidth="1.5" strokeDasharray="4 4" />
      <text x="210" y="166" textAnchor="middle" fill="#94A3B8" fontSize="11">every step recorded in the incident history</text>
    </svg>
  );
}

const POINTS = [
  { title: "Evidence first", body: "Sign-ins, audit logs, devices and cloud activity are collected read-only for each incident." },
  { title: "Reports you can check", body: "Vertex AI writes the investigation; every finding links back to the evidence it rests on." },
  { title: "People decide", body: "High-impact actions wait for approval, and an analyst closes every real Sentinel incident." },
];

export function LoginPage({ onSuccess }: { onSuccess: (session: AuthSessionResponse) => void }) {
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSuccess(await api.login(identifier.trim(), password));
    } catch (err) {
      setError(errorMessage(err, "Sign-in failed."));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen grid md:grid-cols-[1.15fr_minmax(360px,460px)]">
      <section className="hidden md:flex flex-col justify-between bg-night px-12 py-10 text-night-text">
        <div>
          <div className="text-lg font-bold text-paper">AIIR</div>
          <div className="text-sm text-night-muted">Identity threat detection and response</div>
        </div>
        <div className="space-y-8">
          <div>
            <h2 className="max-w-[24ch] text-[30px] font-bold leading-tight text-paper">
              From a Sentinel alert to a defensible decision.
            </h2>
            <p className="mt-3 max-w-[52ch] text-night-text">
              Each identity incident is investigated against its own evidence, explained in a structured report and
              handed to an analyst with a recommendation.
            </p>
          </div>
          <FlowIllustration />
          <ul className="grid max-w-[640px] gap-5 lg:grid-cols-3">
            {POINTS.map((p) => (
              <li key={p.title} className="border-t border-night-line pt-3">
                <div className="font-bold text-paper">{p.title}</div>
                <p className="mt-1 text-sm text-night-muted">{p.body}</p>
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-night-muted">Works with Microsoft Sentinel, Defender for Endpoint, Entra ID and Google Vertex AI.</p>
      </section>

      <div className="flex items-center justify-center p-6">
        <form onSubmit={(e) => void submit(e)} className="w-full max-w-sm space-y-4">
          <div className="md:hidden">
            <div className="text-lg font-bold text-paper">AIIR</div>
            <p className="text-sm text-muted">Investigate identity incidents from Microsoft Sentinel with Vertex AI.</p>
          </div>
          <div>
            <h1 className="text-2xl font-bold">Sign in</h1>
            <p className="text-sm text-muted">Use your analyst or administrator account.</p>
          </div>
          {error && <Notice tone="error">{error}</Notice>}
          <label className="block">
            <span className="label">Username or email</span>
            <input className="field" autoComplete="username" required value={identifier} onChange={(e) => setIdentifier(e.target.value)} />
          </label>
          <label className="block">
            <span className="label">Password</span>
            <input className="field" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
          <button type="submit" className="btn-primary w-full justify-center py-2" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="text-xs text-night-muted">Accounts are created by an administrator. Sessions end after 8 hours.</p>
        </form>
      </div>
    </div>
  );
}
