// Evidence, investigation and report types (backend/app/api/investigation.py, app/models/investigation_report.py).

export interface EvidencePublic {
  evidence_id: string;
  case_id: string;
  source_provider: string;
  source_type: string;
  source_record_id: string;
  event_timestamp: string;
  collection_timestamp: string;
  entity_references: string[];
  evidence_category: string;
  normalized_fields: Record<string, unknown>;
  raw_content: Record<string, unknown>;
  data_classification: string;
  collection_status: "collected" | "missing" | "failed" | string;
  reliability: string;
  provenance: string;
  collection_run_id: string;
  superseded: boolean;
}

export interface EvidenceListResponse {
  items: EvidencePublic[];
  total: number;
  limit: number;
  offset: number;
}

export interface BlastRadiusEntity {
  entity: string;
  entity_type: string;
  relationship_type: string;
  certainty: "confirmed" | "suspected" | "unknown";
  supporting_evidence_ids: string[];
  exposure_type: string;
  risk: string;
  downstream_impact: string;
}

export interface BlastRadiusReport {
  primary_entity: string;
  related_entities: BlastRadiusEntity[];
  summary: string;
  [key: string]: unknown;
}

export type FindingStatus =
  | "SUPPORTED"
  | "NOT AVAILABLE"
  | "INTEGRATION NOT CONFIGURED"
  | "INSUFFICIENT EVIDENCE"
  | "INCONCLUSIVE";

export interface Finding {
  statement: string;
  status: FindingStatus;
  evidence_ids: string[];
}
export interface EntityFinding {
  value: string;
  role: string;
  evidence_ids: string[];
}
export interface Citation {
  evidence_id: string;
  explanation: string;
}
export interface TimelineEntry {
  timestamp: string;
  event: string;
  evidence_ids: string[];
}
export interface RecommendationStep {
  action: string;
  rationale: string;
  priority: "immediate" | "high" | "medium" | "low";
  evidence_ids: string[];
}

export interface ReportBody {
  verdict: "Likely malicious" | "Suspicious" | "Inconclusive" | "Likely benign";
  assessed_severity: string;
  incident_classification: string;
  executive_summary: string;
  affected_identities: EntityFinding[];
  affected_devices: EntityFinding[];
  ip_addresses_and_locations: EntityFinding[];
  suspicious_signin_activity: Finding[];
  authentication_findings: Finding[];
  privilege_and_role_findings: Finding[];
  defender_xdr_findings: Finding[];
  sentinel_findings: Finding[];
  gcp_findings: Finding[];
  azure_activity_findings: Finding[];
  supporting_evidence: Citation[];
  contradicting_evidence: Citation[];
  timeline: TimelineEntry[];
  blast_radius: { summary: string; potentially_affected: string[]; evidence_ids: string[] };
  indicators_of_compromise: { type: string; value: string; evidence_ids: string[] }[];
  false_positive_assessment: { likelihood: string; rationale: string; evidence_ids: string[] };
  missing_evidence: string[];
  limitations: string[];
  risk_assessment: { level: string; rationale: string; evidence_ids: string[] };
  recommended_next_steps: RecommendationStep[];
  recommended_containment_actions: { catalog_action_id: string; target: string; rationale: string; evidence_ids: string[] }[];
  eradication_and_recovery_steps: RecommendationStep[];
  analyst_decision_requirements: string[];
  hypotheses?: Hypothesis[];
}

export interface Hypothesis {
  statement: string;
  explanation_type: "malicious" | "benign";
  status: "supported" | "refuted" | "unresolved";
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
  checks_needed: string[];
}

export interface Cited { entity: string; reason: string; evidence_ids: string[] }
export interface PermissionEntry {
  kind: string; name: string; scope: string | null; privileged: boolean; via: string | null; evidence_id: string;
  activated_until?: string;
}
export interface Restriction { name: string | null; scope: string | null; actions: string[]; evidence_id: string }
export interface PathStep { from: string; to: string; kind: string; detail: string | null; evidence_id: string }

/** Code-computed analysis kept on each investigation (v0.14+). Absent on older investigations. */
export interface Analysis {
  permissions: { principal: string; verified: PermissionEntry[]; potential: PermissionEntry[]; unknown: string[];
                 restrictions?: Restriction[] }[];
  persistence: { category: string; operation: string; time: string | null; initiated_by: string | null;
                 targets: string[]; status: string; evidence_ids: string[] }[];
  non_human: { principal: string; display_name: string | null; identity_kind: string; multi_tenant: boolean;
               owners: unknown[] | null; high_impact_permissions: string[];
               credentials: { total: number; expired: number; long_lived: number; added_since: number };
               findings: string[]; evidence_ids: string[] }[];
  attack_paths: { source: string; target: string; steps: PathStep[]; potential: boolean; statement: string }[];
  behavior: BehaviorProfile[];
  ueba_native?: NativeUeba[];
  malware?: MalwareAnalysis;
  blast_levels: Record<"confirmed" | "observed" | "potentially_exposed" | "unknown" | "remediation_dependencies", Cited[]>;
  graph: { nodes: { id: string; type: string; label: string; critical: boolean }[];
           edges: { from: string; to: string; kind: string; detail: string | null; evidence_id: string; potential: boolean }[] };
  timeline: { time: string; domain: string; summary: string; evidence_ids: string[]; duplicate_of: string | null }[];
  threat_intel: { ip: string; gti: { verdict: string | null; threat_score: number | null } | null;
                  abuseipdb: { score: number | null; reports: number | null } | null;
                  network: { asn: string | null; as_name: string | null; country: string | null } | null;
                  unavailable: string[]; status: string; evidence_ids: string[] }[];
  follow_up: { rounds: number; history: { investigation_id: string; requested: string[]; checks_run: string[];
               skipped: { check: string; reason: string }[]; queries: number; records: number }[] } | null;
}

export interface CatalogRecommendation {
  action_id: string;
  target_id: string;
  parameters: Record<string, unknown>;
  rationale: string;
  evidence_ids: string[];
}

export interface InvestigationReport {
  investigation_id: string;
  report_version: string;
  incident_id: string;
  source_type: string;
  generated_at: string;
  original_incident: Record<string, unknown>;
  initial_severity: string;
  assessed_severity: string;
  model_information: Record<string, unknown>;
  evidence_package_sha256: string;
  evidence_package_truncated: boolean;
  confidence: {
    score: number;
    level: "High" | "Medium" | "Low";
    factors: { coverage: number; corroboration: number; agreement: number };
    sources_answered: number;
    sources_attempted: number;
    independent_sources: string[];
  };
  confidence_note: string;
  signals: { signal: string; direction: "threat" | "benign"; strength: "strong" | "moderate"; statement: string; evidence_ids: string[] }[];
  response_plan_status: "completed" | "failed";
  llm: ReportBody;
  recommendations: CatalogRecommendation[];
  analysis?: Analysis;
}

export interface InvestigationPublic {
  investigation_id: string;
  case_id: string;
  status: "completed" | "failed";
  provider_used: string;
  model_name: string;
  started_at: string;
  completed_at: string;
  verdict: string | null;
  risk_level: string | null;
  confidence: number | null;
  confidence_note: string;
  summary: string;
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
  missing_evidence: string[];
  blast_radius: BlastRadiusReport;
  recommended_action: CatalogRecommendation | null;
  limitations: string[];
  analyst_review_required: boolean;
  validation_errors: string[];
  retry_count: number;
  report: Omit<InvestigationReport, "investigation_id"> | null;
  error_category: string | null;
  error_detail: string | null;
  model_information: Record<string, unknown>;
  prompt_version: string;
  evidence_package_sha256: string;
  attempts: Record<string, unknown>[];
}

export interface InvestigationListResponse {
  items: InvestigationPublic[];
  total: number;
}

export interface CollectContextResponse {
  case_id: string;
  collected_count: number;
  missing_sources: string[];
  items: EvidencePublic[];
}

export type Significance = "high" | "medium" | "low";
export interface Anomaly { dimension: string; observed: string | number; expected: string; reason: string;
                           significance: Significance; evidence_ids: string[] }
export interface BehaviorProfile {
  user: string; baseline_signins: number; status: string; new_countries: string[]; new_apps: string[];
  new_asns?: string[]; window_days?: number | null; days_with_signins?: number | null; truncated?: boolean;
  unusual_hours: number[]; evidence_ids: string[];
  kind?: "human" | "privileged" | "service_principal" | "managed_identity";
  data_quality?: "good" | "limited" | "insufficient" | "unavailable"; coverage?: number | null;
  anomalies?: Anomaly[]; limitations?: string[];
}
export interface NativeUeba {
  identity: string; status: "available" | "no records" | "unavailable"; max_priority: number | null;
  activities: { time: string; activity: string | null; action: string | null; priority: number; source_ip: string | null;
                location: string | null; insights: string[]; evidence_id: string }[];
  profile: Record<string, unknown>; peers: string[]; limitations: string[]; evidence_ids: string[];
}
export type MalwareCategory = "confirmed_malware_detection" | "suspicious_endpoint_activity" | "potential_identity_association"
  | "unconfirmed_credential_theft" | "insufficient_evidence";
export interface MalwareAnalysis {
  status: "not_run" | "no_findings" | "findings"; reason?: string; reasons?: string[]; limitations: string[];
  findings: { category: MalwareCategory; statement: string; evidence_ids: string[]; device?: string; identity?: string }[];
  files: { hash: string; names: string[]; devices: string[]; accounts: string[]; families: string[]; evidence_ids: string[];
           gti: { verdict: string | null; threat_score: number | null; malicious: number | null; undetected: number | null;
                  last_analysis_date: number | null; first_submission_date: number | null } | null }[];
}
