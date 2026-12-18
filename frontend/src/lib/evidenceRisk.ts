import type { InvestigationReport } from "../types/investigation";

export type EvidenceRisk = "Critical" | "High" | "Medium" | "Low";
export const RISK_LEVELS: EvidenceRisk[] = ["Critical", "High", "Medium", "Low"];

/**
 * Rates each evidence record from what code and the validated report already concluded about it:
 * Critical = strong threat signal or malicious IP reputation; High = moderate threat signal or suspicious IP;
 * Medium = cited as supporting the threat; Low = cited against the threat. A record keeps its highest rating.
 * Records with no rating are not assessed, never "safe".
 */
export function rateEvidence(report: InvestigationReport | null): Map<string, EvidenceRisk> {
  const rated = new Map<string, EvidenceRisk>();
  const put = (ids: string[], r: EvidenceRisk) =>
    ids.forEach((id) => { const c = rated.get(id); if (!c || RISK_LEVELS.indexOf(r) < RISK_LEVELS.indexOf(c)) rated.set(id, r); });
  if (!report) return rated;
  put(report.llm.contradicting_evidence.map((c) => c.evidence_id), "Low");
  put(report.llm.supporting_evidence.map((c) => c.evidence_id), "Medium");
  report.signals.forEach((s) => put(s.evidence_ids, s.direction === "benign" ? "Low" : s.strength === "strong" ? "Critical" : "High"));
  report.analysis?.threat_intel.forEach((t) => {
    if (t.status === "malicious") put(t.evidence_ids, "Critical");
    else if (t.status === "suspicious") put(t.evidence_ids, "High");
  });
  return rated;
}
