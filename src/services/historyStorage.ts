import type {
  MessageScanResult,
  ScanHistoryEntry,
  UrlScanReport,
} from '../types/phishguard.ts';

const HISTORY_STORAGE_KEY = 'phishguard_ai_scan_history_v1';
const SETTINGS_STORAGE_KEY = 'phishguard_ai_preferences_v1';
const MAX_HISTORY_ITEMS = 100;

export interface AppPreferences {
  saveHistoryLocally: boolean;
  requireExplicitVtConsent: boolean;
}

const DEFAULT_PREFERENCES: AppPreferences = {
  saveHistoryLocally: true,
  requireExplicitVtConsent: true,
};

export function maskUrlForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const path = parsed.pathname.length > 22 ? `${parsed.pathname.slice(0, 19)}...` : parsed.pathname;
    const queryTag = parsed.search ? '?[params]' : '';
    return `${parsed.protocol}//${parsed.hostname}${path === '/' ? '' : path}${queryTag}`;
  } catch {
    return rawUrl.length > 48 ? `${rawUrl.slice(0, 45)}...` : rawUrl;
  }
}

export function loadPreferences(): AppPreferences {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_PREFERENCES;
    const parsed = JSON.parse(raw) as Partial<AppPreferences>;
    return {
      saveHistoryLocally:
        typeof parsed.saveHistoryLocally === 'boolean'
          ? parsed.saveHistoryLocally
          : DEFAULT_PREFERENCES.saveHistoryLocally,
      requireExplicitVtConsent: true, // Always enforced per security policy
    };
  } catch {
    return DEFAULT_PREFERENCES;
  }
}

export function savePreferences(prefs: AppPreferences): void {
  try {
    localStorage.setItem(
      SETTINGS_STORAGE_KEY,
      JSON.stringify({
        saveHistoryLocally: prefs.saveHistoryLocally,
        requireExplicitVtConsent: true,
      })
    );
  } catch {
    // Ignore storage quota errors
  }
}

export function loadScanHistory(): ScanHistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed as ScanHistoryEntry[];
  } catch {
    return [];
  }
}

export function saveUrlScanToHistory(report: UrlScanReport): ScanHistoryEntry[] {
  const existing = loadScanHistory();
  // Strip sensitive query strings if sensitiveDataCheck flagged them before persisting locally
  const safeSubmittedUrl = report.urlAnalysis.sensitiveDataCheck.hasSensitiveData
    ? `${report.urlAnalysis.protocol.toLowerCase()}://${report.urlAnalysis.domain}${report.urlAnalysis.pathname}?[REDACTED_SENSITIVE_PARAMS]`
    : report.submittedUrl;

  const sanitizedReport: UrlScanReport = {
    ...report,
    submittedUrl: safeSubmittedUrl,
    urlAnalysis: {
      ...report.urlAnalysis,
      normalizedUrl: safeSubmittedUrl,
    },
  };

  const entry: ScanHistoryEntry = {
    scanId: report.scanId,
    scanType: 'url',
    timestamp: report.timestamp,
    maskedTarget: maskUrlForDisplay(safeSubmittedUrl),
    localScore: report.urlAnalysis.score,
    virusTotalSummary: report.virusTotal.available ? report.virusTotal.detectionRatioLabel : null,
    finalScore: report.combined.combinedScore,
    classification: report.combined.combinedClassification,
    report: sanitizedReport,
  };

  const next = [entry, ...existing.filter((item) => item.scanId !== entry.scanId)].slice(
    0,
    MAX_HISTORY_ITEMS
  );
  localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
  return next;
}

export function saveMessageScanToHistory(result: MessageScanResult): ScanHistoryEntry[] {
  const existing = loadScanHistory();

  // Privacy rule: Do not save sensitive raw message contents in persistent history.
  const sanitizedResult: MessageScanResult = {
    ...result,
    suspiciousPhrases: result.suspiciousPhrases.map((phrase) =>
      phrase.replace(/\b\d{4,}\b/g, '[NUM_REDACTED]')
    ),
  };

  const entry: ScanHistoryEntry = {
    scanId: result.scanId,
    scanType: 'message',
    timestamp: result.timestamp,
    maskedTarget: `[${result.channel.toUpperCase()}] ${result.maskedPreview}`,
    localScore: result.score,
    virusTotalSummary: null,
    finalScore: result.score,
    classification: result.classification,
    report: sanitizedResult,
  };

  const next = [entry, ...existing.filter((item) => item.scanId !== entry.scanId)].slice(
    0,
    MAX_HISTORY_ITEMS
  );
  localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
  return next;
}

export function clearScanHistory(): ScanHistoryEntry[] {
  localStorage.removeItem(HISTORY_STORAGE_KEY);
  return [];
}

export interface DashboardMetrics {
  totalUrlScans: number;
  totalMessageScans: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  totalScans: number;
}

export function computeDashboardMetrics(history: ScanHistoryEntry[]): DashboardMetrics {
  let totalUrlScans = 0;
  let totalMessageScans = 0;
  let highRiskCount = 0;
  let mediumRiskCount = 0;
  let lowRiskCount = 0;

  for (const item of history) {
    if (item.scanType === 'url') totalUrlScans += 1;
    else totalMessageScans += 1;

    if (item.classification === 'HIGH RISK') highRiskCount += 1;
    else if (item.classification === 'MEDIUM RISK') mediumRiskCount += 1;
    else lowRiskCount += 1;
  }

  return {
    totalUrlScans,
    totalMessageScans,
    highRiskCount,
    mediumRiskCount,
    lowRiskCount,
    totalScans: history.length,
  };
}
