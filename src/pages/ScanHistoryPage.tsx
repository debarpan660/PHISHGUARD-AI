import { useMemo, useState } from 'react';
import { FileSpreadsheet, History, Search, Trash2 } from 'lucide-react';
import type {
  MessageScanResult,
  RiskLevel,
  ScanHistoryEntry,
  ScanType,
  UrlScanReport,
} from '../types/phishguard.ts';
import { formatHistoryAsCsv, triggerFileDownload } from '../utils/reportExporter.ts';
import { formatTimestamp, getRiskPalette } from '../utils/riskStyles.ts';

interface ScanHistoryPageProps {
  history: ScanHistoryEntry[];
  onInspectReport: (report: UrlScanReport | MessageScanResult) => void;
  onClearHistory: () => void;
}

export function ScanHistoryPage({
  history,
  onInspectReport,
  onClearHistory,
}: ScanHistoryPageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | ScanType>('all');
  const [riskFilter, setRiskFilter] = useState<'all' | RiskLevel>('all');
  const [confirmClear, setConfirmClear] = useState(false);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((entry) => {
      if (typeFilter !== 'all' && entry.scanType !== typeFilter) return false;
      if (riskFilter !== 'all' && entry.classification !== riskFilter) return false;
      if (
        q &&
        !entry.maskedTarget.toLowerCase().includes(q) &&
        !entry.scanId.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [history, searchQuery, typeFilter, riskFilter]);

  return (
    <div className="space-y-6">
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-xl font-semibold text-white">Scan History</h2>
            <p className="mt-1 text-sm text-slate-300">
              Stored locally in browser LocalStorage. Sensitive query parameters and raw message
              contents are redacted prior to storage.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() =>
                triggerFileDownload(
                  'phishguard-scan-history.csv',
                  formatHistoryAsCsv(filtered),
                  'text/csv;charset=utf-8'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-2 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40 disabled:opacity-50"
            >
              <FileSpreadsheet className="h-3.5 w-3.5 text-[#00D9FF]" />
              <span>Export CSV</span>
            </button>

            {history.length > 0 && !confirmClear && (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear History</span>
              </button>
            )}

            {confirmClear && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    onClearHistory();
                    setConfirmClear(false);
                  }}
                  className="rounded-lg bg-red-600 px-3 py-2 text-xs font-semibold text-white hover:bg-red-500"
                >
                  Confirm Clear
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(false)}
                  className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:text-white"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Filter Controls */}
        <div className="mt-5 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by scan ID or domain..."
              className="w-full rounded-lg border border-slate-700 bg-[#080D19] py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#00D9FF] focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="inline-flex rounded-lg border border-slate-800 bg-[#080D19] p-1">
              {(['all', 'url', 'message'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setTypeFilter(t)}
                  className={`rounded-md px-3 py-1 text-xs font-medium uppercase transition-colors ${
                    typeFilter === t
                      ? 'bg-[#00D9FF]/15 text-[#00D9FF]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>

            <div className="inline-flex rounded-lg border border-slate-800 bg-[#080D19] p-1">
              {(['all', 'HIGH RISK', 'MEDIUM RISK', 'LOW RISK'] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRiskFilter(r)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                    riskFilter === r
                      ? 'bg-[#00D9FF]/15 text-[#00D9FF]'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {r === 'all' ? 'All Risk' : r.replace(' RISK', '')}
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>

      {filtered.length === 0 ? (
        <section className="glass-panel rounded-2xl p-10 text-center">
          <History className="mx-auto h-8 w-8 text-slate-500" />
          <h3 className="mt-3 font-display text-base font-semibold text-white">
            {history.length === 0 ? 'No Scans Saved Yet' : 'No Matching Scan Records'}
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            {history.length === 0
              ? 'Execute a URL or message scan to view your audit history here.'
              : 'Adjust your search query or risk/type filters.'}
          </p>
        </section>
      ) : (
        <section className="glass-panel rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-5 py-3.5 font-medium">Scan ID</th>
                  <th className="px-5 py-3.5 font-medium">Type</th>
                  <th className="px-5 py-3.5 font-medium">Target (Masked)</th>
                  <th className="px-5 py-3.5 font-medium text-right">Local</th>
                  <th className="px-5 py-3.5 font-medium text-right">VirusTotal</th>
                  <th className="px-5 py-3.5 font-medium text-right">Final Score</th>
                  <th className="px-5 py-3.5 font-medium">Classification</th>
                  <th className="px-5 py-3.5 font-medium">Date & Time</th>
                  <th className="px-5 py-3.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filtered.map((entry) => {
                  const palette = getRiskPalette(entry.classification);
                  return (
                    <tr key={entry.scanId} className="hover:bg-slate-800/35 transition-colors">
                      <td className="px-5 py-3 font-mono text-xs text-[#00D9FF] whitespace-nowrap">
                        {entry.scanId}
                      </td>
                      <td className="px-5 py-3 font-mono text-xs uppercase text-slate-300">
                        {entry.scanType}
                      </td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-200 max-w-xs truncate">
                        {entry.maskedTarget}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-xs text-slate-300 tabular-nums">
                        {entry.localScore}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-xs text-slate-400 tabular-nums">
                        {entry.virusTotalSummary ?? 'N/A'}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-sm font-semibold text-white tabular-nums">
                        {entry.finalScore}/100
                      </td>
                      <td className="px-5 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${palette.border} ${palette.surface} ${palette.text}`}
                        >
                          {entry.classification}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        {formatTimestamp(entry.timestamp)}
                      </td>
                      <td className="px-5 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => onInspectReport(entry.report)}
                          className="text-xs font-medium text-[#00D9FF] hover:underline whitespace-nowrap"
                        >
                          View Report
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
