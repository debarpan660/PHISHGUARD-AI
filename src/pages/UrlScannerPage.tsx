import { useState, type FormEvent } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FileJson,
  FileSpreadsheet,
  Globe,
  Lock,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import { RiskGauge } from '../components/RiskGauge.tsx';
import { scanUrlRequest } from '../services/apiClient.ts';
import type { UrlScanReport } from '../types/phishguard.ts';
import {
  formatReportAsCsv,
  formatReportAsJson,
  triggerFileDownload,
} from '../utils/reportExporter.ts';
import { formatTimestamp, getRiskPalette, getSeverityStyle } from '../utils/riskStyles.ts';

interface UrlScannerPageProps {
  onScanComplete: (report: UrlScanReport) => void;
  onInspectReport: (report: UrlScanReport) => void;
}

const SAMPLE_URLS = [
  { label: 'Normal URL (Google)', url: 'https://www.google.com' },
  { label: 'Suspicious IP Login', url: 'http://192.168.1.10/login/verify-account' },
  {
    label: 'Brand Impersonation',
    url: 'http://secure-paypal-verify-account.xyz/auth/confirm?user=demo',
  },
];

export function UrlScannerPage({ onScanComplete, onInspectReport }: UrlScannerPageProps) {
  const [urlInput, setUrlInput] = useState('');
  const [useVirusTotal, setUseVirusTotal] = useState(false);
  const [explicitConsent, setExplicitConsent] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanStage, setScanStage] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<UrlScanReport | null>(null);

  const validateClientSide = (raw: string): string | null => {
    const trimmed = raw.trim();
    if (!trimmed) return 'Please enter a URL to inspect.';
    if (!/^https?:\/\//i.test(trimmed)) {
      return 'Include the protocol prefix (http:// or https://).';
    }
    try {
      const parsed = new URL(trimmed);
      if (!parsed.hostname) return 'URL must include a valid hostname.';
      return null;
    } catch {
      return 'Invalid URL syntax. Check for typos or missing characters.';
    }
  };

  const handleScan = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const validationError = validateClientSide(urlInput);
    if (validationError) {
      setError(validationError);
      return;
    }

    if (useVirusTotal && !explicitConsent) {
      setError('You must confirm explicit consent before submitting this URL to VirusTotal.');
      return;
    }

    setScanning(true);
    setScanStage('Parsing URL syntax & running local heuristic rules...');
    try {
      if (useVirusTotal) {
        setTimeout(() => {
          setScanStage('Submitting URL to VirusTotal API v3 & polling threat engines...');
        }, 450);
      }

      const result = await scanUrlRequest({
        url: urlInput.trim(),
        submitToVirusTotal: useVirusTotal,
        explicitConsent: useVirusTotal && explicitConsent,
      });

      setReport(result);
      onScanComplete(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete URL scan.');
    } finally {
      setScanning(false);
      setScanStage('');
    }
  };

  return (
    <div className="space-y-6">
      {/* Input Card */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-xl font-semibold text-white">
              URL Phishing Detection Engine
            </h2>
            <p className="mt-1 text-sm text-slate-300">
              Inspects URL structure, protocol, domain patterns, and optional VirusTotal API v3
              threat intelligence without visiting or opening the target website.
            </p>
          </div>
        </div>

        <form onSubmit={handleScan} className="mt-5 space-y-4">
          <div>
            <label htmlFor="url-input" className="block text-xs font-medium text-slate-300">
              Target URL (http:// or https://)
            </label>
            <div className="mt-2 flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  id="url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login"
                  className="w-full rounded-lg border border-slate-700 bg-[#080D19] py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#00D9FF] focus:outline-none"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-[#00D9FF] to-blue-600 px-5 py-2.5 text-sm font-semibold text-[#080D19] transition-opacity hover:opacity-95 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <Radar className="h-4 w-4" />
                <span>{scanning ? 'Scanning URL...' : 'Analyze URL'}</span>
              </button>
            </div>
          </div>

          {/* Interactive Test Samples */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Quick test inputs:</span>
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample.url}
                type="button"
                onClick={() => {
                  setUrlInput(sample.url);
                  setError(null);
                }}
                className="rounded-md border border-slate-800 bg-slate-900/70 px-2.5 py-1 text-slate-300 hover:border-[#00D9FF]/40 hover:text-white transition-colors"
              >
                {sample.label}
              </button>
            ))}
          </div>

          {/* VirusTotal Privacy Warning & Explicit Consent */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1222] p-4 space-y-3">
            <div className="flex items-start justify-between gap-4">
              <div className="flex items-start gap-3">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00D9FF]" />
                <div>
                  <div className="text-sm font-medium text-white">
                    External VirusTotal API v3 Lookup (Optional)
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    Privacy notice: Submitting a URL to VirusTotal shares the URL indicator with
                    VirusTotal and potentially its security community. Never submit URLs containing
                    passwords, authentication tokens, OTPs, or confidential query parameters.
                  </p>
                </div>
              </div>
              <label className="relative inline-flex cursor-pointer items-center shrink-0">
                <input
                  type="checkbox"
                  checked={useVirusTotal}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setUseVirusTotal(checked);
                    if (!checked) setExplicitConsent(false);
                  }}
                  className="sr-only peer"
                />
                <div className="h-6 w-11 rounded-full bg-slate-700 peer-checked:bg-[#00D9FF] after:absolute after:left-[2px] after:top-[2px] after:h-5 after:w-5 after:rounded-full after:bg-white after:transition-all peer-checked:after:translate-x-5" />
              </label>
            </div>

            {useVirusTotal && (
              <label className="flex items-start gap-2.5 rounded-lg border border-orange-500/25 bg-orange-500/8 p-3 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={explicitConsent}
                  onChange={(e) => setExplicitConsent(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-600 accent-[#00D9FF]"
                />
                <span>
                  I understand this URL contains no secrets or private tokens and explicitly consent
                  to submitting it to VirusTotal API v3 via the secure backend server.
                </span>
              </label>
            )}
          </div>

          {/* Animated Scan Progress */}
          {scanning && (
            <div className="rounded-xl border border-[#00D9FF]/30 bg-[#00D9FF]/8 p-4">
              <div className="flex items-center justify-between text-xs font-medium text-[#00D9FF]">
                <span>{scanStage || 'Analyzing URL...'}</span>
                <span className="font-mono">ACTIVE</span>
              </div>
              <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div className="h-full w-1/3 rounded-full bg-gradient-to-r from-[#00D9FF] to-blue-500 animate-scan-sweep" />
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-red-500/35 bg-red-500/10 p-3.5 text-sm text-red-300"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              <span>{error}</span>
            </div>
          )}
        </form>
      </section>

      {/* Scan Report Output */}
      {report && (
        <section className="space-y-6">
          {/* Header & Export Bar */}
          <div className="glass-panel rounded-xl p-5 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-[#00D9FF]">{report.scanId}</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formatTimestamp(report.timestamp)}</span>
                <span aria-hidden="true">·</span>
                <span>Protocol: {report.urlAnalysis.protocol}</span>
                <span aria-hidden="true">·</span>
                <span>Domain: {report.urlAnalysis.domain}</span>
              </div>
              <div className="mt-1.5 font-mono text-sm text-white break-all">
                {report.submittedUrl}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onInspectReport(report)}
                className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white"
              >
                Full Report View
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerFileDownload(
                    `${report.scanId.toLowerCase()}-url-report.json`,
                    formatReportAsJson(report),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40"
              >
                <FileJson className="h-3.5 w-3.5 text-[#00D9FF]" />
                <span>JSON</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerFileDownload(
                    `${report.scanId.toLowerCase()}-url-report.csv`,
                    formatReportAsCsv(report),
                    'text/csv;charset=utf-8'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-[#00D9FF]" />
                <span>CSV</span>
              </button>
            </div>
          </div>

          {/* Separate Scores + Combined Risk Assessment */}
          <div className="grid gap-4 lg:grid-cols-3">
            <RiskGauge
              title="Local Heuristic Score"
              score={report.urlAnalysis.score}
              classification={report.urlAnalysis.classification}
              subtitle={report.urlAnalysis.explanation}
            />

            {/* VirusTotal Assessment Card */}
            <div className="glass-panel rounded-xl p-5 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-400">
                    VirusTotal Threat Intelligence
                  </span>
                  <span className="font-mono text-xs text-slate-400">
                    {report.virusTotal.available ? 'API v3 Live' : report.virusTotal.status}
                  </span>
                </div>

                {report.virusTotal.available ? (
                  <>
                    <div className="mt-2 flex items-baseline gap-2">
                      <span
                        className={`font-mono text-3xl font-bold tabular-nums ${
                          report.virusTotal.malicious > 0
                            ? 'text-red-400'
                            : report.virusTotal.suspicious > 0
                              ? 'text-orange-400'
                              : 'text-emerald-400'
                        }`}
                      >
                        {report.virusTotal.detectionRatioLabel}
                      </span>
                      <span className="text-xs text-slate-400">malicious / engines</span>
                    </div>
                    <div className="mt-3 grid grid-cols-4 gap-2 text-center font-mono text-xs tabular-nums">
                      <div className="rounded-md bg-slate-900/90 py-1.5">
                        <div className="text-red-400 font-semibold">{report.virusTotal.malicious}</div>
                        <div className="text-[10px] text-slate-500">Mal</div>
                      </div>
                      <div className="rounded-md bg-slate-900/90 py-1.5">
                        <div className="text-orange-400 font-semibold">{report.virusTotal.suspicious}</div>
                        <div className="text-[10px] text-slate-500">Susp</div>
                      </div>
                      <div className="rounded-md bg-slate-900/90 py-1.5">
                        <div className="text-emerald-400 font-semibold">{report.virusTotal.harmless}</div>
                        <div className="text-[10px] text-slate-500">Clean</div>
                      </div>
                      <div className="rounded-md bg-slate-900/90 py-1.5">
                        <div className="text-slate-300 font-semibold">{report.virusTotal.undetected}</div>
                        <div className="text-[10px] text-slate-500">Undet</div>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="mt-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs leading-relaxed text-slate-300">
                    <div className="font-semibold text-slate-200">{report.virusTotal.message}</div>
                    {report.virusTotal.detail && (
                      <div className="mt-1 text-slate-400">{report.virusTotal.detail}</div>
                    )}
                  </div>
                )}
              </div>

              {report.virusTotal.available && (
                <p className="mt-3 text-xs leading-relaxed text-slate-300">
                  {report.virusTotal.message}
                </p>
              )}
            </div>

            <RiskGauge
              title="Combined Final Risk"
              score={report.combined.combinedScore}
              classification={report.combined.combinedClassification}
              subtitle={report.combined.rationale}
            />
          </div>

          {/* Safety Disclaimer */}
          <div className="rounded-xl border border-slate-800 bg-[#0B1222] px-4 py-3 text-xs text-slate-300 flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 shrink-0 text-[#00D9FF]" />
            <span>{report.combined.safetyDisclaimer}</span>
          </div>

          {/* Indicators & Recommendations Split */}
          <div className="grid gap-6 lg:grid-cols-3">
            <div className="lg:col-span-2 glass-panel rounded-xl overflow-hidden">
              <div className="border-b border-slate-800/80 px-5 py-4 flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-white">
                  Local Heuristic Indicators ({report.urlAnalysis.indicators.length})
                </h3>
                <span className="font-mono text-xs text-slate-400 tabular-nums">
                  Deduplicated Rule Engine
                </span>
              </div>

              {report.urlAnalysis.indicators.length === 0 ? (
                <div className="p-6 flex items-center gap-3 text-sm text-slate-300">
                  <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
                  <span>
                    No structural or keyword phishing indicators were triggered for this URL.
                  </span>
                </div>
              ) : (
                <div className="divide-y divide-slate-800/70">
                  {report.urlAnalysis.indicators.map((indicator) => (
                    <div key={indicator.id} className="p-4 sm:px-5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="font-medium text-white">{indicator.name}</div>
                        <div className="flex items-center gap-2">
                          <span
                            className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${getSeverityStyle(
                              indicator.severity
                            )}`}
                          >
                            {indicator.severity}
                          </span>
                          <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums">
                            +{indicator.scoreContribution} pts
                          </span>
                        </div>
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                        {indicator.description}
                      </p>
                      {indicator.evidence && (
                        <div className="mt-2 font-mono text-xs text-[#00D9FF] break-all">
                          Matched: {indicator.evidence}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="glass-panel rounded-xl p-5 space-y-4">
              <h3 className="font-display text-base font-semibold text-white">
                Security Recommendations
              </h3>
              <ul className="space-y-3 text-xs leading-relaxed text-slate-300">
                {report.urlAnalysis.recommendations.map((rec, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span
                      className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${
                        getRiskPalette(report.combined.combinedClassification).bar
                      }`}
                    />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>

              {report.virusTotal.available && report.virusTotal.flaggedBy.length > 0 && (
                <div className="border-t border-slate-800 pt-4">
                  <div className="text-xs font-semibold text-white">
                    Flagging VirusTotal Engines
                  </div>
                  <div className="mt-2 space-y-1.5 max-h-44 overflow-y-auto">
                    {report.virusTotal.flaggedBy.map((vendor) => (
                      <div
                        key={vendor.engine}
                        className="flex items-center justify-between text-xs rounded-md bg-slate-900/70 px-2.5 py-1.5"
                      >
                        <span className="text-slate-200 font-medium">{vendor.engine}</span>
                        <span
                          className={`font-mono ${
                            vendor.category === 'malicious' ? 'text-red-400' : 'text-orange-400'
                          }`}
                        >
                          {vendor.result}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
