// Single HTTP client for the backend. Same-origin in production (FastAPI serves the SPA);
// in development Vite proxies /api to http://localhost:8080 (see vite.config.ts).
import type {
  ActionExecution,
  AnalystAction,
  ApprovalItem,
  AuditListResponse,
  AuthSessionResponse,
  CaseDetailPublic,
  CaseListResponse,
  CaseNotePublic,
  ConnectivityCheckResult,
  CreateUserPayload,
  DashboardSummaryResponse,
  IntegrationHealthResponse,
  LifecycleEvent,
  PolicyConfig,
  ResolutionClassification,
  SentinelSyncResponse,
  TimeWindow,
  UpdateCasePayload,
  UpdateUserPayload,
  UserListResponse,
  ReadCapability,
  UserPublic,
  WriteAccess,
} from "../types/api";
import type {
  BlastRadiusReport,
  CollectContextResponse,
  EvidenceListResponse,
  InvestigationListResponse,
  InvestigationPublic,
  InvestigationReport,
} from "../types/investigation";

export class ApiError extends Error {
  status: number;
  category: string | null;
  constructor(status: number, message: string, category: string | null = null) {
    super(message);
    this.status = status;
    this.category = category;
  }
}

let currentCsrfToken = "";
let onUnauthorized: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  currentCsrfToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

function describeDetail(detail: unknown): { message: string; category: string | null } {
  if (typeof detail === "string") return { message: detail, category: null };
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const d = detail as { message?: unknown; category?: unknown };
    return {
      message: typeof d.message === "string" ? d.message : JSON.stringify(detail),
      category: typeof d.category === "string" ? d.category : null,
    };
  }
  if (Array.isArray(detail)) {
    const parts = detail.map((e) => {
      const item = e as { loc?: unknown[]; msg?: string };
      const field = Array.isArray(item.loc) ? item.loc.filter((p) => p !== "body").join(".") : "";
      return field ? `${field}: ${item.msg ?? "invalid"}` : (item.msg ?? "invalid input");
    });
    return { message: parts.join("; "), category: "validation_error" };
  }
  return { message: "Request failed.", category: null };
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers ?? {});
  if (!headers.has("Content-Type") && init.body) headers.set("Content-Type", "application/json");
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && currentCsrfToken) {
    headers.set("X-CSRF-Token", currentCsrfToken);
  }
  let res: Response;
  try {
    res = await fetch(path, { ...init, method, headers, credentials: "include" });
  } catch {
    throw new ApiError(0, "The server could not be reached. Check that the backend is running.", "network");
  }
  if (res.status === 204) return undefined as T;
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    if (res.status === 401 && onUnauthorized && !path.endsWith("/auth/login")) onUnauthorized();
    const detail = data && typeof data === "object" && "detail" in data ? (data as { detail: unknown }).detail : null;
    const { message, category } = describeDetail(detail ?? `Request failed with status ${res.status}`);
    throw new ApiError(res.status, message, category);
  }
  return data as T;
}

const enc = encodeURIComponent;
const qs = (params: Record<string, string | number | boolean | undefined>) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
};
const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

export const api = {
  // Auth & users
  login: (identifier: string, password: string) =>
    post<AuthSessionResponse>("/api/v1/auth/login", { identifier, password }),
  getMe: () => request<AuthSessionResponse>("/api/v1/auth/me"),
  logout: () => post<void>("/api/v1/auth/logout"),
  listUsers: () => request<UserListResponse>("/api/v1/users"),
  createUser: (payload: CreateUserPayload) => post<UserPublic>("/api/v1/users", payload),
  updateUser: (userId: string, payload: UpdateUserPayload) =>
    request<UserPublic>(`/api/v1/users/${enc(userId)}`, { method: "PATCH", body: JSON.stringify(payload) }),

  // Dashboard, audit, integrations
  getDashboard: (window?: TimeWindow) => request<DashboardSummaryResponse>(`/api/v1/dashboard${qs({ window })}`),
  listAudit: (limit = 50, offset = 0) => request<AuditListResponse>(`/api/v1/audit${qs({ limit, offset })}`),
  getIntegrationHealth: () => request<IntegrationHealthResponse>("/api/v1/integrations/health"),
  checkIntegrations: () =>
    post<{ results: ConnectivityCheckResult[]; write_access: WriteAccess; read_capabilities: ReadCapability[]; health: IntegrationHealthResponse }>("/api/v1/integrations/check"),
  syncSentinel: () => post<SentinelSyncResponse>("/api/v1/sentinel/sync"),

  // Cases & lifecycle
  listCases: (params: Record<string, string | number | boolean | undefined>) =>
    request<CaseListResponse>(`/api/v1/cases${qs(params)}`),
  getCase: (caseId: string) => request<CaseDetailPublic>(`/api/v1/cases/${enc(caseId)}`),
  updateCase: (caseId: string, payload: UpdateCasePayload) =>
    request<CaseDetailPublic>(`/api/v1/cases/${enc(caseId)}`, { method: "PATCH", body: JSON.stringify(payload) }),
  getLifecycle: (caseId: string) =>
    request<{ case_id: string; status: string; events: LifecycleEvent[]; analyst_actions: AnalystAction[] }>(
      `/api/v1/cases/${enc(caseId)}/lifecycle`
    ),
  applyLifecycleAction: (
    caseId: string,
    action: AnalystAction,
    reason: string,
    classification?: ResolutionClassification,
    closeInSentinel = false
  ) =>
    post<CaseDetailPublic>(`/api/v1/cases/${enc(caseId)}/lifecycle`, {
      action, reason, classification, ...(closeInSentinel ? { close_in_sentinel: true } : {}),
    }),
  addCaseNote: (caseId: string, content: string) =>
    post<CaseNotePublic>(`/api/v1/cases/${enc(caseId)}/notes`, { content }),

  // Evidence & investigation
  listEvidence: (params: Record<string, string | number | boolean | undefined>) =>
    request<EvidenceListResponse>(`/api/v1/evidence${qs(params)}`),
  recollectEvidence: (caseId: string) => post<CollectContextResponse>(`/api/v1/cases/${enc(caseId)}/collect`),
  /** Start the investigation of a new incident, or re-run it from a review state. */
  startInvestigation: (caseId: string) => post<InvestigationPublic | null>(`/api/v1/cases/${enc(caseId)}/investigate`),
  listInvestigations: (caseId: string) =>
    request<InvestigationListResponse>(`/api/v1/cases/${enc(caseId)}/investigations`),
  getReport: (caseId: string) => request<InvestigationReport>(`/api/v1/cases/${enc(caseId)}/report`),
  getBlastRadius: (caseId: string) => request<BlastRadiusReport>(`/api/v1/cases/${enc(caseId)}/blast-radius`),

  // Approvals & response
  listApprovals: (params: { status?: string; case_id?: string } = {}) =>
    request<{ items: ApprovalItem[]; total: number }>(`/api/v1/approvals${qs(params)}`),
  requestApproval: (payload: {
    case_id: string;
    action_id: string;
    target_id: string;
    parameters: Record<string, unknown>;
  }) =>
    post<{ approval: ApprovalItem; policy: Record<string, unknown>; deduplicated: boolean }>(
      "/api/v1/approvals",
      payload
    ),
  decideApproval: (approvalId: string, decision: "approved" | "rejected", reason: string) =>
    post<ApprovalItem>(`/api/v1/approvals/${enc(approvalId)}/decide`, { decision, reason }),
  listActions: (caseId?: string) =>
    request<{ items: ActionExecution[]; total: number }>(`/api/v1/actions${qs({ case_id: caseId })}`),
  executeAction: (payload: {
    case_id: string;
    action_id: string;
    target_id: string;
    parameters: Record<string, unknown>;
    approval_id: string;
  }) => post<{ execution: ActionExecution; idempotent_replay: boolean }>("/api/v1/actions/execute", payload),
  recoverAction: (executionId: string, reason: string, confirmRiskAcknowledged: boolean) =>
    post<ActionExecution>(`/api/v1/actions/${enc(executionId)}/recover`, {
      reason,
      confirm_risk_acknowledged: confirmRiskAcknowledged,
    }),
  getPolicyConfig: () => request<PolicyConfig>("/api/v1/policy/config"),
  updatePolicyConfig: (payload: { kill_switch?: boolean; reset_circuit_breaker?: boolean }) =>
    request<PolicyConfig>("/api/v1/policy/config", { method: "PATCH", body: JSON.stringify(payload) }),
  reportPdfUrl: (caseId: string) => `/api/v1/cases/${enc(caseId)}/report.pdf`,
};
