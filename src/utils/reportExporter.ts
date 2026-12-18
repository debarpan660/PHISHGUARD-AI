import type { MessageScanResult, ScanHistoryEntry, UrlScanReport } from '../types/phishguard.ts';

function escapeCsvCell(value: string | number | null | undefined): string {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function formatReportAsJson(report: UrlScanReport | MessageScanResult): string {
  return JSON.stringify(report, null, 2);
}

export function formatReportAsCsv(report: UrlScanReport | MessageScanResult): string {
  const headers = [
    'Scan ID',
    'Scan Type',
    'Timestamp',
    'Target',
    'Local Heuristic Score',
    'VirusTotal Detection Ratio',
    'Final Risk Score',
    'Risk Classification',
    'Indicator Name',
    'Indicator Severity',
    'Score Contribution',
    'Indicator Explanation',
    'Recommended Actions',
  ];

  const isUrl = report.scanType === 'url';
  const target = isUrl ? report.submittedUrl : `[${report.channel.toUpperCase()}] ${report.maskedPreview}`;
  const localScore = isUrl ? report.urlAnalysis.score : report.score;
  const vtRatio = isUrl
    ? report.virusTotal.available
      ? report.virusTotal.detectionRatioLabel
      : report.virusTotal.status
    : 'N/A (Local Only)';
  const finalScore = isUrl ? report.combined.combinedScore : report.score;
  const classification = isUrl ? report.combined.combinedClassification : report.classification;
  const indicators = isUrl ? report.urlAnalysis.indicators : report.indicators;
  const recommendations = isUrl
    ? report.urlAnalysis.recommendations.join(' | ')
    : report.recommendations.join(' | ');

  const rows: string[] = [headers.map(escapeCsvCell).join(',')];

  if (indicators.length === 0) {
    rows.push(
      [
        report.scanId,
        report.scanType.toUpperCase(),
        report.timestamp,
        target,
        localScore,
        vtRatio,
        finalScore,
        classification,
        'None detected',
        'LOW',
        0,
        isUrl ? report.urlAnalysis.explanation : report.explanation,
        recommendations,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  } else {
    for (const indicator of indicators) {
      rows.push(
        [
          report.scanId,
          report.scanType.toUpperCase(),
          report.timestamp,
          target,
          localScore,
          vtRatio,
          finalScore,
          classification,
          indicator.name,
          indicator.severity,
          indicator.scoreContribution,
          indicator.description,
          recommendations,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    }
  }

  return rows.join('\n');
}

export function formatHistoryAsCsv(history: ScanHistoryEntry[]): string {
  const headers = [
    'Scan ID',
    'Scan Type',
    'Timestamp',
    'Masked Item',
    'Local Score',
    'VirusTotal Ratio',
    'Final Score',
    'Classification',
  ];

  const rows = [
    headers.map(escapeCsvCell).join(','),
    ...history.map((entry) =>
      [
        entry.scanId,
        entry.scanType.toUpperCase(),
        entry.timestamp,
        entry.maskedTarget,
        entry.localScore,
        entry.virusTotalSummary ?? 'N/A',
        entry.finalScore,
        entry.classification,
      ]
        .map(escapeCsvCell)
        .join(',')
    ),
  ];

  return rows.join('\n');
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
