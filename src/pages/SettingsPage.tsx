import { useState } from 'react';
import { CheckCircle2, Lock, Server, ShieldAlert, Trash2 } from 'lucide-react';
import type { AppPreferences } from '../services/historyStorage.ts';
import type { BackendHealthStatus } from '../types/phishguard.ts';

interface SettingsPageProps {
  health: BackendHealthStatus | null;
  preferences: AppPreferences;
  historyCount: number;
  onUpdatePreferences: (prefs: AppPreferences) => void;
  onClearHistory: () => void;
  onRefreshHealth: () => void;
}

export function SettingsPage({
  health,
  preferences,
  historyCount,
  onUpdatePreferences,
  onClearHistory,
  onRefreshHealth,
}: SettingsPageProps) {
  const [clearedBanner, setClearedBanner] = useState(false);

  return (
    <div className="space-y-6">
      {/* Backend & VirusTotal Security Status */}
      <section className="glass-panel rounded-2xl p-6 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-3">
            <Server className="h-5 w-5 text-[#00D9FF]" />
            <div>
              <h2 className="font-display text-lg font-semibold text-white">
                Backend & VirusTotal API v3 Configuration
              </h2>
              <p className="text-xs text-slate-400">
                API credentials reside exclusively in server-side environment variables and are never
                exposed to browser code.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onRefreshHealth}
            className="rounded-lg border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40 hover:text-white self-start sm:self-auto"
          >
            Refresh Status
          </button>
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-[#0B1222] p-4">
            <div className="text-xs text-slate-400">Express API Server</div>
            <div className="mt-1 font-mono text-sm font-semibold text-emerald-400">
              {health?.status === 'ok' ? 'Reachable' : 'Unavailable'}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#0B1222] p-4">
            <div className="text-xs text-slate-400">VIRUSTOTAL_API_KEY (Server)</div>
            <div
              className={`mt-1 font-mono text-sm font-semibold ${
                health?.virustotalConfigured ? 'text-emerald-400' : 'text-orange-400'
              }`}
            >
              {health?.virustotalConfigured ? 'Configured' : 'Not Configured'}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#0B1222] p-4">
            <div className="text-xs text-slate-400">Pinned External Host</div>
            <div className="mt-1 font-mono text-xs text-slate-200 truncate">
              www.virustotal.com/api/v3
            </div>
          </div>
        </div>

        {!health?.virustotalConfigured && (
          <div className="rounded-xl border border-orange-500/25 bg-orange-500/8 p-4 text-xs leading-relaxed text-slate-300">
            To enable live VirusTotal API v3 threat intelligence lookups, set{' '}
            <code className="font-mono text-orange-300">VIRUSTOTAL_API_KEY</code> in your server
            environment or Secrets configuration and restart the server. Local heuristic URL and
            message scanning remain fully functional without an external key.
          </div>
        )}
      </section>

      {/* Privacy & Storage Preferences */}
      <section className="glass-panel rounded-2xl p-6 space-y-5">
        <div className="flex items-center gap-3">
          <Lock className="h-5 w-5 text-[#00D9FF]" />
          <div>
            <h2 className="font-display text-lg font-semibold text-white">
              Privacy & LocalStorage Controls
            </h2>
            <p className="text-xs text-slate-400">
              Control how scan summaries are persisted in your browser.
            </p>
          </div>
        </div>

        <div className="divide-y divide-slate-800/80 rounded-xl border border-slate-800 bg-[#0B1222]">
          <div className="flex items-center justify-between gap-4 p-4">
            <div>
              <div className="text-sm font-medium text-white">
                Save Masked Scan Summaries to LocalStorage
              </div>
              <div className="mt-0.5 text-xs text-slate-400">
                Powers the Overview dashboard and Scan History. Raw message contents and sensitive
                URL parameters are always redacted before storage.
              </div>
            </div>
            <label className="relative inline-flex cursor-pointer items-center shrink-0">
              <input
                type="checkbox"
                checked={preferences.saveHistoryLocally}
                onChange={(e) =>
                  onUpdatePreferences({
                    ...preferences,
                    saveHistoryLocally: e.target.checked,
                  })
                }
                className="sr-only peer"
              />
              <div className="h-6 w-11 rounded-full bg-slate-700 peer-checked:bg-[#00D9FF] after:absolute after:left-[2px] after:top-[2px] after:h-5 after:w-5 after:rounded-full after:bg-white after:transition-all peer-checked:after:translate-x-5" />
            </label>
          </div>

          <div className="flex items-center justify-between gap-4 p-4">
            <div>
              <div className="text-sm font-medium text-white">
                Require Explicit Consent Before VirusTotal Submission
              </div>
              <div className="mt-0.5 text-xs text-slate-400">
                Enforced by application security policy so URLs are never sent externally without
                explicit user approval.
              </div>
            </div>
            <span className="font-mono text-xs font-semibold text-emerald-400 whitespace-nowrap">
              Always Enforced
            </span>
          </div>

          <div className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="text-sm font-medium text-white">
                Stored Local History Records ({historyCount})
              </div>
              <div className="mt-0.5 text-xs text-slate-400">
                Permanently delete all locally cached scan reports from this browser.
              </div>
            </div>
            <button
              type="button"
              disabled={historyCount === 0}
              onClick={() => {
                onClearHistory();
                setClearedBanner(true);
                setTimeout(() => setClearedBanner(false), 3000);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/35 bg-red-500/10 px-3.5 py-2 text-xs font-medium text-red-300 hover:bg-red-500/20 disabled:opacity-50 self-start sm:self-auto"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Purge Local History</span>
            </button>
          </div>
        </div>

        {clearedBanner && (
          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            <span>Local scan history has been cleared.</span>
          </div>
        )}
      </section>

      {/* Risk Threshold Reference */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="h-5 w-5 text-[#00D9FF]" />
          <h2 className="font-display text-lg font-semibold text-white">
            Scoring Classification Thresholds
          </h2>
        </div>
        <div className="mt-4 grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/8 p-4">
            <div className="font-mono text-sm font-bold text-emerald-400">0 – 29 · LOW RISK</div>
            <p className="mt-1.5 text-xs text-slate-300">
              Minimal heuristic indicators. Does not guarantee safety; verify domain authenticity
              independently.
            </p>
          </div>
          <div className="rounded-xl border border-orange-500/30 bg-orange-500/8 p-4">
            <div className="font-mono text-sm font-bold text-orange-400">30 – 59 · MEDIUM RISK</div>
            <p className="mt-1.5 text-xs text-slate-300">
              Suspicious patterns or single-engine flags detected. Exercise caution and verify
              out-of-band.
            </p>
          </div>
          <div className="rounded-xl border border-red-500/30 bg-red-500/8 p-4">
            <div className="font-mono text-sm font-bold text-red-400">60 – 100 · HIGH RISK</div>
            <p className="mt-1.5 text-xs text-slate-300">
              Strong phishing indicators or multiple malicious VirusTotal verdicts. Do not interact
              or submit credentials.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
