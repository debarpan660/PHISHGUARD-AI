import { useMemo, useState, type FormEvent } from 'react';
import { AlertCircle, Lock, Radar, ShieldAlert } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { lookupVirusTotalRequest } from '../services/apiClient.ts';
import type { VirusTotalReport } from '../types/phishguard.ts';
import { formatTimestamp } from '../utils/riskStyles.ts';

interface ThreatIntelPageProps {
  vtConfigured: boolean | null;
}

function encodeClientBase64Url(input: string): string {
  try {
    const bytes = new TextEncoder().encode(input);
    let binary = '';
    for (const b of bytes) {
      binary += String.fromCharCode(b);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  } catch {
    return '';
  }
}

export function ThreatIntelPage({ vtConfigured }: ThreatIntelPageProps) {
  const [urlInput, setUrlInput] = useState('');
  const [explicitConsent, setExplicitConsent] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [intelResult, setIntelResult] = useState<{
    scanId: string;
    normalizedUrl: string;
    urlId: string;
    virusTotal: VirusTotalReport;
  } | null>(null);

  const previewUrlId = useMemo(() => {
    const trimmed = urlInput.trim();
    if (!/^https?:\/\//i.test(trimmed)) return null;
    try {
      const normalized = new URL(trimmed).toString();
      return encodeClientBase64Url(normalized);
    } catch {
      return null;
    }
  }, [urlInput]);

  const handleLookup = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!urlInput.trim()) {
      setError('Enter an http:// or https:// URL to query VirusTotal API v3.');
      return;
    }
    if (!explicitConsent) {
      setError('Explicit consent is required before submitting any URL to VirusTotal.');
      return;
    }

    setLoading(true);
    try {
      const res = await lookupVirusTotalRequest({
        url: urlInput.trim(),
        explicitConsent: true,
      });
      setIntelResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'VirusTotal lookup failed.');
    } finally {
      setLoading(false);
    }
  };

  const chartData = intelResult?.virusTotal.available
    ? [
        { name: 'Malicious', count: intelResult.virusTotal.malicious, fill: '#EF4444' },
        { name: 'Suspicious', count: intelResult.virusTotal.suspicious, fill: '#F97316' },
        { name: 'Harmless', count: intelResult.virusTotal.harmless, fill: '#22C55E' },
        { name: 'Undetected', count: intelResult.virusTotal.undetected, fill: '#64748B' },
      ]
    : [];

  return (
    <div className="space-y-6">
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-xl font-semibold text-white">
              VirusTotal API v3 Threat Intelligence
            </h2>
            <p className="mt-1 text-sm text-slate-300">
              Submits a sanitized URL via <span className="font-mono text-xs">POST /urls</span>,
              polls <span className="font-mono text-xs">GET /analyses/&#123;id&#125;</span>, and
              retrieves engine verdicts from{' '}
              <span className="font-mono text-xs">GET /urls/&#123;url_id&#125;</span> strictly on the
              server.
            </p>
          </div>
          <div className="font-mono text-xs text-slate-300 shrink-0">
            Server Key:{' '}
            <span className={vtConfigured ? 'text-emerald-400' : 'text-orange-400'}>
              {vtConfigured ? 'Configured' : 'Not Configured'}
            </span>
          </div>
        </div>

        <form onSubmit={handleLookup} className="mt-5 space-y-4">
          <div>
            <label htmlFor="vt-url" className="block text-xs font-medium text-slate-300">
              URL Indicator
            </label>
            <div className="mt-2 flex flex-col gap-3 sm:flex-row">
              <input
                id="vt-url"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://www.google.com"
                className="flex-1 rounded-lg border border-slate-700 bg-[#080D19] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-[#00D9FF] focus:outline-none"
                spellCheck={false}
              />
              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-[#00D9FF] to-blue-600 px-5 py-2.5 text-sm font-semibold text-[#080D19] hover:opacity-95 disabled:opacity-60 whitespace-nowrap"
              >
                <Radar className="h-4 w-4" />
                <span>{loading ? 'Polling VirusTotal...' : 'Query VirusTotal v3'}</span>
              </button>
            </div>
            {previewUrlId && (
              <div className="mt-2 font-mono text-xs text-slate-400 break-all">
                URL-Safe Base64 ID (unpadded): <span className="text-[#00D9FF]">{previewUrlId}</span>
              </div>
            )}
          </div>

          <label className="flex items-start gap-2.5 rounded-xl border border-orange-500/25 bg-orange-500/8 p-3.5 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={explicitConsent}
              onChange={(e) => setExplicitConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 accent-[#00D9FF]"
            />
            <span>
              <strong>Privacy Confirmation:</strong> Submitting a URL shares it with VirusTotal and
              potentially its security community. I confirm this URL contains no passwords, OTPs,
              session tokens, or private query parameters.
            </span>
          </label>

          {loading && (
            <div className="rounded-xl border border-[#00D9FF]/30 bg-[#00D9FF]/8 p-4">
              <div className="text-xs font-medium text-[#00D9FF]">
                Submitting URL & polling VirusTotal analysis endpoint...
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div className="h-full w-1/3 rounded-full bg-[#00D9FF] animate-scan-sweep" />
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

      {intelResult && (
        <section className="space-y-6">
          {!intelResult.virusTotal.available ? (
            <div className="glass-panel rounded-xl p-6">
              <div className="flex items-start gap-3">
                <Lock className="mt-0.5 h-5 w-5 text-orange-400 shrink-0" />
                <div>
                  <h3 className="font-display text-base font-semibold text-white">
                    {intelResult.virusTotal.message}
                  </h3>
                  {intelResult.virusTotal.detail && (
                    <p className="mt-1 text-sm text-slate-300">{intelResult.virusTotal.detail}</p>
                  )}
                  <p className="mt-2 font-mono text-xs text-slate-400">
                    Status: {intelResult.virusTotal.status} · Lookup ID: {intelResult.scanId}
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="grid gap-6 lg:grid-cols-2">
              <div className="glass-panel rounded-xl p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="font-display text-base font-semibold text-white">
                    Engine Detection Breakdown
                  </h3>
                  <span className="font-mono text-xs text-[#00D9FF]">
                    {intelResult.virusTotal.detectionRatioLabel}
                  </span>
                </div>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData} margin={{ top: 10, right: 10, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                      <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} />
                      <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={12} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0D1526',
                          borderColor: '#1E293B',
                          borderRadius: '8px',
                          color: '#F8FAFC',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
                        {chartData.map((entry) => (
                          <Cell key={entry.name} fill={entry.fill} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="glass-panel rounded-xl p-5 space-y-4">
                <h3 className="font-display text-base font-semibold text-white">
                  Report Metadata & Flagging Vendors
                </h3>
                <div className="space-y-2 text-xs text-slate-300">
                  <div>
                    <span className="text-slate-400">Normalized URL:</span>{' '}
                    <span className="font-mono text-slate-100 break-all">
                      {intelResult.normalizedUrl}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400">Reputation Score:</span>{' '}
                    <span className="font-mono text-slate-100 tabular-nums">
                      {intelResult.virusTotal.reputation ?? 'N/A'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400">Last Analysis:</span>{' '}
                    <span className="font-mono text-slate-100 tabular-nums">
                      {intelResult.virusTotal.lastAnalysisDate
                        ? formatTimestamp(intelResult.virusTotal.lastAnalysisDate)
                        : 'Current submission'}
                    </span>
                  </div>
                </div>

                <div className="border-t border-slate-800 pt-3">
                  {intelResult.virusTotal.flaggedBy.length === 0 ? (
                    <div className="flex items-start gap-2 text-xs text-slate-300">
                      <ShieldAlert className="mt-0.5 h-4 w-4 text-[#00D9FF] shrink-0" />
                      <span>{intelResult.virusTotal.message}</span>
                    </div>
                  ) : (
                    <div className="space-y-1.5 max-h-48 overflow-y-auto">
                      {intelResult.virusTotal.flaggedBy.map((v) => (
                        <div
                          key={v.engine}
                          className="flex items-center justify-between rounded-md bg-slate-900/75 px-3 py-2 text-xs"
                        >
                          <span className="font-medium text-white">{v.engine}</span>
                          <span
                            className={`font-mono ${
                              v.category === 'malicious' ? 'text-red-400' : 'text-orange-400'
                            }`}
                          >
                            {v.result}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
