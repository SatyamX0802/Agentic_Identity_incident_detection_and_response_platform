import { useCallback, useEffect, useState } from "react";
import { Layout, type NavSection } from "./components/Layout";
import { AppSkeleton } from "./components/ui";
import { api, setCsrfToken, setUnauthorizedHandler } from "./lib/api";
import { ActionsPage } from "./pages/ActionsPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { AuditPage } from "./pages/AuditPage";
import { CaseDetailPage } from "./pages/CaseDetailPage";
import { CasesPage } from "./pages/CasesPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EvidencePage } from "./pages/EvidencePage";
import { IntegrationsPage } from "./pages/IntegrationsPage";
import { LoginPage } from "./pages/LoginPage";
import { UsersPage } from "./pages/UsersPage";
import type { AuthSessionResponse } from "./types/api";

const SECTIONS: NavSection[] = ["dashboard", "cases", "evidence", "approvals", "actions", "integrations", "users", "audit"];

interface Route {
  section: NavSection;
  caseId: string | null;
}

function parseHash(): Route {
  const parts = window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const section = (SECTIONS as string[]).includes(parts[0] ?? "") ? (parts[0] as NavSection) : "dashboard";
  const caseId = section === "cases" && parts[1] ? decodeURIComponent(parts[1]) : null;
  return { section, caseId };
}

function toHash(route: Route): string {
  return route.caseId ? `#/cases/${encodeURIComponent(route.caseId)}` : `#/${route.section}`;
}

export function App() {
  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [checking, setChecking] = useState(true);
  const [route, setRoute] = useState<Route>(parseHash);

  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const navigate = useCallback((next: Route) => {
    const hash = toHash(next);
    if (window.location.hash !== hash) window.location.hash = hash;
    setRoute(next);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setCsrfToken("");
      setSession(null);
    });
    let mounted = true;
    api
      .getMe()
      .then((me) => {
        if (!mounted) return;
        setCsrfToken(me.csrf_token);
        setSession(me);
      })
      .catch(() => {
        if (mounted) setSession(null);
      })
      .finally(() => {
        if (mounted) setChecking(false);
      });
    return () => {
      mounted = false;
      setUnauthorizedHandler(null);
    };
  }, []);

  if (checking) {
    return <AppSkeleton />;
  }

  if (!session) {
    return (
      <LoginPage
        onSuccess={(s) => {
          setCsrfToken(s.csrf_token);
          setSession(s);
        }}
      />
    );
  }

  async function handleLogout() {
    try {
      await api.logout();
    } finally {
      setCsrfToken("");
      setSession(null);
      navigate({ section: "dashboard", caseId: null });
    }
  }

  const isAdmin = session.user.role === "admin";
  const section: NavSection = (route.section === "users" || route.section === "audit") && !isAdmin ? "dashboard" : route.section;
  const openCase = (caseId: string) => navigate({ section: "cases", caseId });
  const go = (s: NavSection) => navigate({ section: s, caseId: null });

  return (
    <Layout session={session} active={section} onNavigate={go} onLogout={handleLogout}>
      {section === "dashboard" && <DashboardPage onSelectCase={openCase} onNavigate={go} />}
      {section === "cases" &&
        (route.caseId ? (
          <CaseDetailPage caseId={route.caseId} session={session} onBack={() => go("cases")} onNavigate={go} />
        ) : (
          <CasesPage onSelectCase={openCase} />
        ))}
      {section === "evidence" && <EvidencePage onSelectCase={openCase} />}
      {section === "approvals" && <ApprovalsPage currentUsername={session.user.username} isAdmin={isAdmin} onSelectCase={openCase} />}
      {section === "actions" && <ActionsPage isAdmin={isAdmin} onSelectCase={openCase} />}
      {section === "integrations" && <IntegrationsPage isAdmin={isAdmin} />}
      {section === "users" && isAdmin && <UsersPage currentUserId={session.user.user_id} />}
      {section === "audit" && isAdmin && <AuditPage onSelectCase={openCase} />}
    </Layout>
  );
}

export default App;
