import { Download, FileJson, FileSpreadsheet, ShieldAlert, X } from 'lucide-react';
import type { MessageScanResult, UrlScanReport } from '../types/phishguard.ts';
import {
  formatReportAsCsv,
  formatReportAsJson,
  triggerFileDownload,
} from '../utils/reportExporter.ts';
import { formatTimestamp, getRiskPalette, getSeverityStyle } from '../utils/riskStyles.ts';

interface DetailedReportModalProps {
  report: UrlScanReport | MessageScanResult | null;
  onClose: () => void;
}

export function DetailedReportModal({ report, onClose }: DetailedReportModalProps) {
  if (!report) return null;

  const isUrl = report.scanType === 'url';
  const finalScore = isUrl ? report.combined.combinedScore : report.score;
  const finalLevel = isUrl ? report.combined.combinedClassification : report.classification;
  const localScore = isUrl ? report.urlAnalysis.score : report.score;
  const indicators = isUrl ? report.urlAnalysis.indicators : report.indicators;
  const recommendations = isUrl ? report.urlAnalysis.recommendations : report.recommendations;
  const palette = getRiskPalette(finalLevel);

  const handleExportJson = () => {
    triggerFileDownload(
      `${report.scanId.toLowerCase()}-report.json`,
      formatReportAsJson(report),
      'application/json'
    );
  };

  const handleExportCsv = () => {
    triggerFileDownload(
      `${report.scanId.toLowerCase()}-report.csv`,
      formatReportAsCsv(report),
      'text/csv;charset=utf-8'
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-modal-title"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-800 bg-[#0D1526] shadow-2xl">
        <div className="flex items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="font-mono text-[#00D9FF]">{report.scanId}</span>
              <span aria-hidden="true">·</span>
              <span>{isUrl ? 'URL Security Assessment' : 'Message Security Assessment'}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">{formatTimestamp(report.timestamp)}</span>
            </div>
            <h2
              id="report-modal-title"
              className="mt-1 font-display text-lg font-semibold text-white truncate"
            >
              Detailed Phishing Analysis Report
            </h2>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40 hover:text-white whitespace-nowrap"
            >
              <FileJson className="h-3.5 w-3.5 text-[#00D9FF]" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40 hover:text-white whitespace-nowrap"
            >
              <FileSpreadsheet className="h-3.5 w-3.5 text-[#00D9FF]" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              aria-label="Close report modal"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          {/* Target & Score Overview */}
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2 rounded-xl border border-slate-800 bg-[#101827] p-4">
              <div className="text-xs text-slate-400">
                {isUrl ? 'Submitted URL' : `Analyzed ${report.channel.toUpperCase()} Message (Protected Preview)`}
              </div>
              <div className="mt-1.5 font-mono text-sm text-slate-100 break-all">
                {isUrl ? report.submittedUrl : report.maskedPreview}
              </div>
              {isUrl && (
                <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <span>Domain: <strong className="font-mono text-slate-200">{report.urlAnalysis.domain}</strong></span>
                  <span aria-hidden="true">·</span>
                  <span>Protocol: <strong className="font-mono text-slate-200">{report.urlAnalysis.protocol}</strong></span>
                  <span aria-hidden="true">·</span>
                  <span>Port: <strong className="font-mono text-slate-200">{report.urlAnalysis.port}</strong></span>
                </div>
              )}
            </div>

            <div className={`rounded-xl border p-4 ${palette.border} ${palette.surface}`}>
              <div className="text-xs text-slate-300">Final Assessment</div>
              <div className={`mt-1 font-mono text-2xl font-bold tabular-nums ${palette.text}`}>
                {finalScore} / 100
              </div>
              <div className={`mt-1 text-xs font-semibold ${palette.text}`}>{finalLevel}</div>
              <div className="mt-2 text-[11px] text-slate-300 tabular-nums">
                Local Heuristic: {localScore}/100
                {isUrl && (
                  <>
                    {' · '}VT:{' '}
                    {report.virusTotal.available
                      ? report.virusTotal.detectionRatioLabel
                      : 'Unavailable'}
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Combined Rationale / Explanation */}
          <div className="rounded-xl border border-slate-800 bg-[#101827] p-4">
            <h3 className="text-sm font-semibold text-white">Analysis Summary</h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              {isUrl ? report.combined.rationale : report.explanation}
            </p>
            <p className="mt-2 text-xs text-slate-400">
              {isUrl ? report.combined.safetyDisclaimer : report.safetyDisclaimer}
            </p>
          </div>

          {/* VirusTotal Details (URL only) */}
          {isUrl && (
            <div className="rounded-xl border border-slate-800 bg-[#101827] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-white">
                  VirusTotal API v3 Threat Intelligence
                </h3>
                <span className="font-mono text-xs text-slate-400">
                  {report.virusTotal.available
                    ? `Detection Ratio: ${report.virusTotal.detectionRatioLabel}`
                    : `Status: ${report.virusTotal.status}`}
                </span>
              </div>
              {report.virusTotal.available ? (
                <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg bg-slate-900/80 p-3">
                    <div className="text-xs text-slate-400">Malicious</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-red-400 tabular-nums">
                      {report.virusTotal.malicious}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-900/80 p-3">
                    <div className="text-xs text-slate-400">Suspicious</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-orange-400 tabular-nums">
                      {report.virusTotal.suspicious}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-900/80 p-3">
                    <div className="text-xs text-slate-400">Harmless</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-emerald-400 tabular-nums">
                      {report.virusTotal.harmless}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-900/80 p-3">
                    <div className="text-xs text-slate-400">Undetected</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-300 tabular-nums">
                      {report.virusTotal.undetected}
                    </div>
                  </div>
                </div>
              ) : (
                <p className="mt-2 text-sm text-slate-300">
                  {report.virusTotal.message}
                  {report.virusTotal.detail ? ` (${report.virusTotal.detail})` : ''}
                </p>
              )}
            </div>
          )}

          {/* Detected Indicators */}
          <div>
            <h3 className="text-sm font-semibold text-white">
              Detected Indicators ({indicators.length})
            </h3>
            {indicators.length === 0 ? (
              <div className="mt-2 rounded-xl border border-slate-800 bg-[#101827] p-4 text-sm text-slate-300">
                No heuristic phishing indicators were triggered in this scan.
              </div>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-xl border border-slate-800 bg-[#101827]">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 text-xs text-slate-400">
                    <tr>
                      <th className="px-4 py-3 font-medium">Indicator</th>
                      <th className="px-4 py-3 font-medium">Severity</th>
                      <th className="px-4 py-3 font-medium text-right">Score</th>
                      <th className="px-4 py-3 font-medium">Explanation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {indicators.map((ind) => (
                      <tr key={ind.id} className="align-top">
                        <td className="px-4 py-3 font-medium text-slate-100">
                          <div>{ind.name}</div>
                          {ind.evidence && (
                            <div className="mt-1 font-mono text-xs text-[#00D9FF] break-all">
                              {ind.evidence}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-semibold ${getSeverityStyle(
                              ind.severity
                            )}`}
                          >
                            {ind.severity}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right font-mono text-slate-200 tabular-nums">
                          +{ind.scoreContribution}
                        </td>
                        <td className="px-4 py-3 text-xs leading-relaxed text-slate-300">
                          {ind.description}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Recommendations */}
          <div className="rounded-xl border border-slate-800 bg-[#101827] p-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldAlert className="h-4 w-4 text-[#00D9FF]" />
              <span>Recommended Security Actions</span>
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-300">
              {recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2.5">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#00D9FF]" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="flex items-center justify-between border-t border-slate-800 bg-[#0B1222] px-6 py-3">
          <span className="text-xs text-slate-400 flex items-center gap-1.5">
            <Download className="h-3.5 w-3.5 text-slate-400" />
            <span>Export full audit trail in JSON or CSV format</span>
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-slate-800 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
