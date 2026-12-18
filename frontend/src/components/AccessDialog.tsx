import { useEffect, useRef } from "react";
import type { RequiredAccess } from "../types/api";

export interface AccessProblem {
  title: string;
  error?: string;
  identity?: string;
  access: RequiredAccess[];
}

/** The access a refused action needs, from an execution's observed state or a Sentinel close outcome. */
export function accessProblem(title: string, state: Record<string, unknown> | null | undefined): AccessProblem | null {
  const access = state?.required_access;
  if (!Array.isArray(access) || access.length === 0) return null;
  return {
    title,
    access: access as RequiredAccess[],
    error: typeof state?.error === "string" ? state.error : undefined,
    identity: typeof state?.identity === "string" ? state.identity : undefined,
  };
}

const WHERE: Record<string, string> = {
  "Microsoft Graph application permission":
    "Microsoft Entra admin center › App registrations › this app › API permissions › Add a permission › Microsoft Graph › Application permissions. Then select Grant admin consent.",
  "Defender for Endpoint API application permission":
    "Microsoft Entra admin center › App registrations › this app › API permissions › Add a permission › APIs my organization uses › WindowsDefenderATP › Application permissions. Then select Grant admin consent.",
  "Azure role":
    "Azure portal › the Sentinel workspace or its resource group › Access control (IAM) › Add role assignment, and choose this app's service principal.",
  "Microsoft Entra role":
    "Microsoft Entra admin center › Roles & admins › the role › Add assignments, and choose this app's service principal.",
};

export function AccessDialog({ problem, onClose }: { problem: AccessProblem | null; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (problem && !dialog.open) dialog.showModal();
    if (!problem && dialog.open) dialog.close();
  }, [problem]);

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      aria-labelledby="access-title"
      className="w-[min(36rem,calc(100vw-2rem))] rounded border border-line bg-paper p-0 text-ink shadow-xl backdrop:bg-ink/40"
    >
      {problem && (
        <div className="p-5">
          <h2 id="access-title" className="text-lg font-bold">Access needed: {problem.title}</h2>
          <p className="mt-1 text-sm text-muted">
            The app does not have the access this change needs, so nothing was changed. Grant the access below, then try again.
            {problem.identity && <> The app that needs it has client ID <span className="font-mono text-ink">{problem.identity}</span>.</>}
          </p>
          <ul className="mt-4 space-y-3">
            {problem.access.map((a) => (
              <li key={`${a.type}:${a.name}`} className="border-l-2 border-bad pl-3 text-sm">
                <div className="text-muted">{a.type}</div>
                <div className="font-mono font-bold">{a.name}</div>
                {a.alternatives.length > 0 && <div className="text-muted">Or one of: {a.alternatives.join(", ")}</div>}
                {a.note && <div>{a.note}</div>}
                {WHERE[a.type] && <div className="mt-1 text-ink-soft">{WHERE[a.type]}</div>}
              </li>
            ))}
          </ul>
          {problem.error && (
            <details className="mt-4 text-sm">
              <summary className="cursor-pointer text-muted">Details</summary>
              <p className="mt-1 break-words font-mono text-xs">{problem.error}</p>
            </details>
          )}
          <form method="dialog" className="mt-5 flex justify-end">
            <button type="submit" className="btn-primary" autoFocus>Close</button>
          </form>
        </div>
      )}
    </dialog>
  );
}
