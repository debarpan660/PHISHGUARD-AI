export type RiskLevel = 'LOW RISK' | 'MEDIUM RISK' | 'HIGH RISK';
export type IndicatorSeverity = 'LOW' | 'MEDIUM' | 'HIGH';
export type ScanType = 'url' | 'message';
export type MessageChannel = 'sms' | 'email' | 'whatsapp' | 'other';

export interface ThreatIndicator {
  id: string;
  name: string;
  description: string;
  severity: IndicatorSeverity;
  scoreContribution: number;
  evidence?: string;
}

export interface UrlHeuristicResult {
  normalizedUrl: string;
  protocol: string;
  domain: string;
  port: string;
  pathname: string;
  score: number;
  classification: RiskLevel;
  indicators: ThreatIndicator[];
  explanation: string;
  recommendations: string[];
  sensitiveDataCheck: {
    hasSensitiveData: boolean;
    reasons: string[];
  };
}

export type VirusTotalStatus =
  | 'not_requested'
  | 'completed'
  | 'pending'
  | 'unavailable'
  | 'rate_limited'
  | 'auth_error'
  | 'blocked_privacy';

export interface VirusTotalVendorFinding {
  engine: string;
  category: 'malicious' | 'suspicious';
  result: string;
}

export interface VirusTotalReport {
  status: VirusTotalStatus;
  available: boolean;
  urlId?: string;
  analysisId?: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
  totalMeaningfulEngines: number;
  detectionRatio: number; // 0..1
  detectionRatioLabel: string; // e.g. "4 / 92"
  reputation: number | null;
  lastAnalysisDate: string | null;
  flaggedBy: VirusTotalVendorFinding[];
  message: string;
  detail?: string;
}

export interface CombinedAssessment {
  combinedScore: number;
  combinedClassification: RiskLevel;
  localScore: number;
  localClassification: RiskLevel;
  virusTotalWeightApplied: boolean;
  rationale: string;
  safetyDisclaimer: string;
}

export interface UrlScanReport {
  scanId: string;
  scanType: 'url';
  timestamp: string;
  submittedUrl: string;
  urlAnalysis: UrlHeuristicResult;
  virusTotal: VirusTotalReport;
  combined: CombinedAssessment;
}

export interface MessageScanResult {
  scanId: string;
  scanType: 'message';
  timestamp: string;
  channel: MessageChannel;
  characterCount: number;
  maskedPreview: string;
  score: number;
  classification: RiskLevel;
  suspiciousPhrases: string[];
  indicators: ThreatIndicator[];
  explanation: string;
  recommendations: string[];
  safetyDisclaimer: string;
}

export interface ScanHistoryEntry {
  scanId: string;
  scanType: ScanType;
  timestamp: string;
  maskedTarget: string;
  localScore: number;
  virusTotalSummary: string | null;
  finalScore: number;
  classification: RiskLevel;
  report: UrlScanReport | MessageScanResult;
}

export interface BackendHealthStatus {
  status: 'ok';
  virustotalConfigured: boolean;
  serverTime: string;
}
