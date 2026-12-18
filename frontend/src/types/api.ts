// Typed contract mirroring backend/app/models/schemas.py and the v6 API (see docs/API_ENDPOINT_REGISTRY.md).

export type Role = "admin" | "analyst";
export type SourceType = "sentinel";
export type IncidentSource =
  | "microsoft_sentinel"
  | "microsoft_defender_xdr"
  | "microsoft_entra_id"
  | "gcp_audit_logs";
export type Severity = "Low" | "Medium" | "High" | "Critical";
export type Priority = "P1" | "P2" | "P3" | "P4";

export type LifecycleState =
  | "RECEIVED"
  | "NORMALIZING"
  | "TRIAGE_PENDING"
  | "TRIAGING"
  | "CONTEXT_COLLECTION_PENDING"
  | "COLLECTING_CONTEXT"
  | "INVESTIGATION_PENDING"
  | "INVESTIGATING"
  | "INVESTIGATION_VALIDATION"
  | "RISK_ASSESSMENT"
  | "POLICY_EVALUATION"
  | "RECOMMENDATION_READY"
  | "PENDING_ANALYST_REVIEW"
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "RESPONSE_PENDING"
  | "VERIFYING"
  | "RESOLVED"
  | "FAILED"
  | "INCONCLUSIVE";

export type AnalystAction = "investigate" | "resolve" | "reinvestigate" | "recollect" | "return_to_review";
export type TimeWindow = "24h" | "7d" | "15d" | "30d";
export type ResolutionClassification = "TruePositive" | "BenignPositive" | "FalsePositive" | "Undetermined";

export interface UserPublic {
  user_id: string;
  username: string;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface AuthSessionResponse {
  user: UserPublic;
  csrf_token: string;
  expires_at: string;
}

export interface UserListResponse {
  items: UserPublic[];
  total: number;
}

export interface CreateUserPayload {
  username: string;
  email: string;
  password: string;
  role: Role;
}

export interface UpdateUserPayload {
  role?: Role;
  is_active?: boolean;
}

export type IntegrationStatus = "NOT CONFIGURED" | "NOT VERIFIED" | "CONNECTED" | "ERROR" | "UNAVAILABLE";

export interface IntegrationHealthItem {
  key: string;
  provider: string;
  status: IntegrationStatus;
  mode_note: string;
  last_checked_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_error_category: string | null;
}

export interface SentinelSyncStatus {
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_result: string;
  last_error: string | null;
  last_error_category: string | null;
  cursor_last_modified_utc: string | null;
  last_counts: Record<string, number>;
  in_progress: boolean;
  poll_interval_seconds: number;
}

export interface IntegrationHealthResponse {
  vertex_ai_model: string;
  vertex_ai_location: string;
  gcp_project: string;
  pipeline_execution: string;
  providers: IntegrationHealthItem[];
  sentinel_sync: SentinelSyncStatus;
}

export interface ConnectivityCheckResult {
  key: string;
  status: IntegrationStatus;
  category?: string;
  error?: string;
  checked_at: string;
}

export interface WriteAccess {
  executor: {
    configured: boolean;
    client_id: string;
    shared_with_reader: boolean;
    errors: Record<string, string>;
    actions: { action_id: string; allowed: boolean | null; missing: string[] }[];
  };
  read_only_apps_with_write_permissions: { setting: string; client_id: string; permissions: string[] }[];
  next_steps: string[];
  note: string;
}

export interface ReadCapability {
  id: string;
  used_for: string;
  resource: string;
  requires: string[];
  licence: string | null;
  missing: string[];
  status: "available" | "available_empty" | "missing_permission" | "licence_or_feature_unavailable" | "api_error" | "not_configured" | "unknown";
  detail: string;
}

export interface SentinelSyncResponse {
  result: "success" | "partial" | "no_incidents";
  fetched: number;
  new_cases: number;
  deduplicated: number;
  warnings: string[];
  case_ids: string[];
  more_available: boolean;
  filter_fallback_used: boolean;
  cursor_last_modified_utc: string;
}

export interface AuditEventPublic {
  event_id: string;
  timestamp: string;
  actor: string;
  role: string;
  case_id: string | null;
  operation: string;
  target: string;
  result: string;
  reason: string | null;
  correlation_id: string | null;
}

export interface AuditListResponse {
  items: AuditEventPublic[];
  total: number;
  durability_notice: string;
}

export interface ExtractedEntities {
  identities: string[];
  devices: string[];
  service_accounts: string[];
  ip_addresses: string[];
  resources: string[];
}

export interface TriageResultPublic {
  triage_id: string;
  triaged_at: string;
  incident_type: string;
  initial_severity: Severity;
  initial_priority: Priority;
  extracted_facts: ExtractedEntities;
  classifications: string[];
  uncertain_attributes: string[];
  missing_information: string[];
  potential_false_positive: boolean;
  duplicate_hint: string | null;
  malformed_warnings: string[];
  can_authorize_action: false;
}

export interface CaseNotePublic {
  note_id: string;
  author: string;
  role: string;
  content: string;
  created_at: string;
}

export interface LifecycleEvent {
  event_id: string;
  timestamp: string;
  previous_state: LifecycleState | null;
  new_state: LifecycleState;
  actor: string;
  actor_role: string;
  reason: string;
  reference: string | null;
  error: string | null;
}

export interface Disposition {
  policy_version: string;
  decision: "analyst_review" | "inconclusive";
  source_type: SourceType;
  deterministic_risk: Severity;
  ai_assessed_risk: Severity | null;
  risk_factors: string[];
  approval_workflow_required: boolean;
  needs_more_evidence: boolean;
  actions: GatedAction[];
  reasons: string[];
  investigation_id?: string;
  evaluated_at?: string;
}

export type Lane = "deny" | "auto_execute" | "human_approval";

export interface GatedAction {
  action_id: string;
  target_id: string;
  parameters: Record<string, unknown>;
  lane: Lane;
  decision: string;
  action_risk: Severity | null;
  eligible_for_execution: boolean;
  automatic_checks: Record<string, boolean>;
  reasons: string[];
}

export interface PolicyConfig {
  kill_switch: boolean;
  circuit_breaker_open: boolean;
  circuit_breaker_reason: string | null;
  hourly_action_cap: number;
  per_target_hourly_cap: number;
}

export interface Resolution {
  resolved_by: string;
  automatic: boolean;
  reason: string;
  classification: string;
  resolved_at: string;
  provider_write_performed: boolean;
  note?: string;
  sentinel_close?: { status: "closed" | "failed" | "unknown"; error?: string; identity?: string; required_access?: RequiredAccess[] };
}

export interface RequiredAccess {
  type: string;
  name: string;
  alternatives: string[];
  note?: string;
}

export interface CaseSummaryPublic {
  case_id: string;
  incident_id: string;
  provider_incident_id: string | null;
  incident_number: number | null;
  dedupe_key: string;
  title: string;
  source: IncidentSource;
  source_type: SourceType;
  status: LifecycleState;
  investigation_status: "not_started" | "queued" | "running" | "completed" | "failed";
  incident_time: string | null;
  disposition_decision: string | null;
  severity: Severity;
  priority: Priority;
  assigned_to: string | null;
  duplicate_count: number;
  created_at: string;
  updated_at: string;
  incident_type: string | null;
  identities: string[];
  non_human_identities: string[];
  verdict: string | null;
  assessed_severity: Severity | null;
}

export interface CaseDetailPublic extends CaseSummaryPublic {
  description: string;
  entities: ExtractedEntities;
  triage: TriageResultPublic | null;
  notes: CaseNotePublic[];
  raw_incident: Record<string, unknown>;
  provider_metadata: Record<string, unknown>;
  disposition: Disposition | null;
  resolution: Resolution | null;
  last_error: { stage: string; category: string; detail: string | null; at: string } | null;
  analyst_actions: AnalystAction[];
  lifecycle_events: LifecycleEvent[];
}

export interface IntakeResponse {
  case: CaseDetailPublic;
  deduplicated: boolean;
  message: string;
}

export interface CaseListResponse {
  items: CaseSummaryPublic[];
  total: number;
  limit: number;
  offset: number;
}

export interface UpdateCasePayload {
  severity?: Severity;
  priority?: Priority;
  assigned_to?: string;
}

export interface DashboardSummaryResponse {
  total_cases: number;
  active_cases: number;
  open_incidents: number;
  investigating_incidents: number;
  pending_review: number;
  pending_approvals: number;
  resolved_incidents: number;
  failed_investigations: number;
  inconclusive_incidents: number;
  not_investigated: number;
  window: TimeWindow | null;
  severity_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  recent_incidents: CaseSummaryPublic[];
  recent_activity: AuditEventPublic[];
  integrations: IntegrationHealthResponse;
  incident_trend: { date: string; count: number }[];
  incident_categories: Record<string, number>;
  identity_kinds: { human?: number; non_human?: number; none_named?: number };
  response_outcomes: Record<string, number>;
  verified_contained: number;
  behavior_anomaly_count: number;
  behavior_anomaly_incidents: CaseSummaryPublic[];
  malware_identity_count: number;
  malware_identity_incidents: CaseSummaryPublic[];
}

export interface ApprovalItem {
  approval_id: string;
  case_id: string;
  case_title: string | null;
  case_status: LifecycleState | null;
  case_severity: Severity | null;
  source_type: SourceType | null;
  action_id: string;
  action_description: string | null;
  action_category: string | null;
  reversible: string | null;
  target_id: string;
  parameters: Record<string, unknown>;
  risk: string;
  action_risk: string;
  policy_version: string;
  action_fingerprint: string;
  requester: string;
  approver: string | null;
  requested_at: string;
  expires_at: string;
  decided_at: string | null;
  status: "pending" | "approved" | "rejected" | "expired" | "invalidated" | "executed";
  decision_reason: string | null;
  recommendation_rationale: string | null;
  supporting_evidence_ids: string[];
  investigation_id: string | null;
  verdict: string | null;
  is_expired: boolean;
}

export interface ActionExecution {
  execution_id: string;
  case_id: string;
  action_id: string;
  target_id: string;
  parameters: Record<string, unknown>;
  approval_id: string | null;
  status: string;
  state_history: string[];
  verification_status: string;
  observed_state: Record<string, unknown>;
  executed_by: string;
  reversible: string;
  recovery_notes: string;
  recovery_status: string | null;
  created_at: string;
  updated_at: string;
}
