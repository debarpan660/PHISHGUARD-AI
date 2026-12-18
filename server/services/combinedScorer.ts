import type { CombinedAssessment, RiskLevel, UrlHeuristicResult, VirusTotalReport } from '../../src/types/phishguard.ts';
import { classifyScore } from './urlAnalyzer.ts';

export function computeCombinedAssessment(
  local: UrlHeuristicResult,
  vt: VirusTotalReport
): CombinedAssessment {
  const safetyDisclaimer =
    'Low risk scores or zero external detections do not guarantee a website is safe. Newly registered or targeted phishing URLs can evade automated scanners.';

  if (!vt.available) {
    return {
      combinedScore: local.score,
      combinedClassification: local.classification,
      localScore: local.score,
      localClassification: local.classification,
      virusTotalWeightApplied: false,
      rationale:
        vt.status === 'not_requested'
          ? 'Assessment reflects local heuristic analysis only (external VirusTotal submission was not requested).'
          : `Assessment reflects local heuristic analysis only (${vt.message})`,
      safetyDisclaimer,
    };
  }

  let combinedScore = local.score;
  let combinedClassification: RiskLevel = local.classification;
  let rationale = '';

  if (vt.malicious >= 2) {
    const vtBoost = Math.min(100, 65 + vt.malicious * 5);
    combinedScore = Math.max(local.score, vtBoost);
    combinedClassification = 'HIGH RISK';
    rationale = `VirusTotal reported ${vt.malicious} malicious engine detections (${vt.detectionRatioLabel}). Combined risk is escalated to HIGH RISK regardless of local heuristic score.`;
  } else if (vt.malicious === 1 || vt.suspicious >= 2) {
    const vtBoost = Math.min(100, 45 + vt.malicious * 15 + vt.suspicious * 5);
    combinedScore = Math.max(local.score, vtBoost);
    combinedClassification = combinedScore >= 60 ? 'HIGH RISK' : 'MEDIUM RISK';
    rationale = `VirusTotal reported ${vt.malicious} malicious and ${vt.suspicious} suspicious detection(s) (${vt.detectionRatioLabel}). Combined assessment enforces at least MEDIUM RISK.`;
  } else if (vt.suspicious === 1) {
    combinedScore = Math.max(local.score, Math.min(100, local.score + 15));
    combinedClassification =
      local.score >= 20 ? (combinedScore >= 60 ? 'HIGH RISK' : 'MEDIUM RISK') : classifyScore(combinedScore);
    rationale = `VirusTotal reported 1 suspicious engine verdict (${vt.detectionRatioLabel}), increasing overall caution alongside local heuristic findings.`;
  } else {
    // Zero VT malicious & suspicious detections: NEVER reduce local risk or claim guaranteed safe
    combinedScore = local.score;
    combinedClassification = local.classification;
    rationale =
      local.score >= 30
        ? `VirusTotal returned 0 detections across ${vt.totalMeaningfulEngines} engines, but local heuristics identified ${local.indicators.length} risk indicator(s) (${local.score}/100). Local risk classification is preserved.`
        : `VirusTotal returned 0 detections across ${vt.totalMeaningfulEngines} engines and local heuristics scored ${local.score}/100. Zero detections never guarantee a URL is safe.`;
  }

  return {
    combinedScore,
    combinedClassification,
    localScore: local.score,
    localClassification: local.classification,
    virusTotalWeightApplied: true,
    rationale,
    safetyDisclaimer,
  };
}
