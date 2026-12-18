import { createContext, useEffect, useState, type ReactNode } from "react";
import { api } from "../lib/api";
import type { AuthSessionResponse, DashboardSummaryResponse } from "../types/api";
import { Icon, type IconName } from "./Icon";
import { TopProgress, formatTime } from "./ui";

export type NavSection =
  | "dashboard"
  | "cases"
  | "evidence"
  | "approvals"
  | "actions"
  | "integrations"
  | "users"
  | "audit";

/** True while a Sentinel synchronization is running, so pages can show incoming incidents as placeholders. */
export const SentinelSyncing = createContext(false);

interface LayoutProps {
  session: AuthSessionResponse;
  active: NavSection;
  onNavigate: (section: NavSection) => void;
  onLogout: () => Promise<void>;
  children: ReactNode;
}

const NAV_GROUPS: Array<{ label: string | null; items: Array<{ id: NavSection; label: string; icon: IconName; adminOnly?: boolean }> }> = [
  { label: null, items: [
    { id: "dashboard", label: "Overview", icon: "overview" },
    { id: "cases", label: "Incidents", icon: "incidents" },
    { id: "evidence", label: "Evidence search", icon: "evidence" },
  ] },
  { label: "Response", items: [
    { id: "approvals", label: "Approvals", icon: "approvals" },
    { id: "actions", label: "Response actions", icon: "actions" },
  ] },
  { label: "Platform", items: [
    { id: "integrations", label: "Integrations", icon: "integrations" },
    { id: "audit", label: "Audit history", icon: "audit", adminOnly: true },
    { id: "users", label: "Users", icon: "users", adminOnly: true },
  ] },
];

export function Layout({ session, active, onNavigate, onLogout, children }: LayoutProps) {
  const isAdmin = session.user.role === "admin";
  const [collapsed, setCollapsed] = useState(false);
  const [dash, setDash] = useState<DashboardSummaryResponse | null>(null);

  useEffect(() => {
    let mounted = true;
    async function load() {
      try {
        const d = await api.getDashboard();
        if (mounted) setDash(d);
      } catch {
        /* counts are optional; pages show their own errors */
      }
    }
    void load();
    const id = window.setInterval(() => void load(), 15000);
    return () => {
      mounted = false;
      window.clearInterval(id);
    };
  }, [active]);

  const counts: Partial<Record<NavSection, number | null>> = {
    approvals: dash?.pending_approvals,
    cases: dash ? dash.pending_review + dash.failed_investigations : null,
  };
  const sync = dash?.integrations.sentinel_sync;

  return (
    <div className="min-h-screen md:flex">
      <aside className={`${collapsed ? "md:w-16" : "md:w-60"} md:shrink-0 md:sticky md:top-0 md:h-screen border-b md:border-b-0 md:border-r border-night-line bg-night text-night-text flex flex-col`}>
        <div className="flex items-center justify-between gap-2 px-4 pt-4 pb-3">
          {!collapsed && (
            <div className="min-w-0">
              <div className="text-lg font-bold leading-tight text-paper">AIIR</div>
              <div className="truncate text-xs text-night-muted">Identity threat response</div>
            </div>
          )}
          <button type="button" onClick={() => setCollapsed(!collapsed)} className="hidden md:inline-flex rounded p-1 text-night-muted hover:bg-night-soft hover:text-paper"
                  aria-label={collapsed ? "Expand navigation" : "Collapse navigation"} aria-expanded={!collapsed}>
            <Icon name={collapsed ? "expand" : "collapse"} className="h-4 w-4" />
          </button>
          <button type="button" onClick={() => void onLogout()} className="text-sm text-night-accent underline underline-offset-2 md:hidden">
            Sign out
          </button>
        </div>
        <nav aria-label="Primary" className="flex md:flex-col gap-0.5 overflow-x-auto px-2 pb-2 md:flex-1 md:overflow-y-auto">
          {NAV_GROUPS.map((group) => {
            const items = group.items.filter((i) => !i.adminOnly || isAdmin);
            return (
              <div key={group.label ?? "main"} className="flex md:flex-col gap-0.5 md:mt-3 first:md:mt-0">
                {group.label && !collapsed && <div className="hidden md:block px-3 pb-1 text-xs text-night-muted">{group.label}</div>}
                {items.map((item) => {
                  const selected = item.id === active;
                  const count = counts[item.id];
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={selected ? "page" : undefined}
                      title={collapsed ? item.label : undefined}
                      onClick={() => onNavigate(item.id)}
                      className={`relative flex items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm font-bold ${
                        selected ? "bg-night-soft text-paper" : "text-night-text hover:bg-night-soft/60 hover:text-paper"
                      }`}
                    >
                      {selected && <span aria-hidden className="absolute left-0 top-1.5 bottom-1.5 hidden w-[3px] rounded-r bg-night-accent md:block" />}
                      <Icon name={item.icon} className="h-[18px] w-[18px]" />
                      <span className={collapsed ? "md:sr-only" : "flex-1"}>{item.label}</span>
                      {count ? (
                        <span className={`rounded-full bg-night-accent px-1.5 text-xs font-bold text-night ${collapsed ? "md:absolute md:right-1 md:top-0.5" : ""}`}
                              aria-label={`${count} waiting`}>
                          {count}
                        </span>
                      ) : null}
                    </button>
                  );
                })}
              </div>
            );
          })}
        </nav>
        <div className={`hidden md:block border-t border-night-line px-4 py-3 text-sm ${collapsed ? "md:hidden" : ""}`}>
          <div className="mb-2 rounded-md border border-bad/50 bg-bad/15 px-2.5 py-1.5 text-xs font-bold text-[#FCA5A5]">
            Live response: approved actions change Microsoft
          </div>
          {sync && (
            <p className="mb-2 text-xs text-night-muted">
              Sentinel sync: {sync.last_success_at ? `last success ${formatTime(sync.last_success_at)}` : sync.last_error_category ? `failing (${sync.last_error_category})` : "no successful sync yet"}
            </p>
          )}
          <div className="font-bold truncate text-paper">{session.user.username}</div>
          <div className="text-night-muted truncate">{session.user.role === "admin" ? "Administrator" : "Analyst"}</div>
          <button type="button" onClick={() => void onLogout()} className="mt-2 inline-flex items-center gap-1.5 text-night-text hover:text-paper">
            <Icon name="signout" className="h-4 w-4" /> Sign out
          </button>
        </div>
      </aside>

      {sync?.in_progress && <TopProgress label="Syncing incidents from Microsoft Sentinel" />}
      <div className="flex-1 min-w-0">
        <main className="mx-auto w-full max-w-[1440px] px-4 md:px-8 py-6">
          <SentinelSyncing.Provider value={!!sync?.in_progress}>{children}</SentinelSyncing.Provider>
        </main>
      </div>
    </div>
  );
}
