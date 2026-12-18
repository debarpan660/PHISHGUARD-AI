import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Globe,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { computeDashboardMetrics } from '../services/historyStorage.ts';
import type { MessageScanResult, ScanHistoryEntry, UrlScanReport } from '../types/phishguard.ts';
import { formatTimestamp, getRiskPalette } from '../utils/riskStyles.ts';
import type { NavSection } from '../components/Sidebar.tsx';

interface OverviewPageProps {
  history: ScanHistoryEntry[];
  onNavigate: (section: NavSection) => void;
  onInspectReport: (report: UrlScanReport | MessageScanResult) => void;
}

export function OverviewPage({ history, onNavigate, onInspectReport }: OverviewPageProps) {
  const metrics = computeDashboardMetrics(history);

  const riskDistributionData = [
    { name: 'High Risk', value: metrics.highRiskCount, color: '#EF4444' },
    { name: 'Medium Risk', value: metrics.mediumRiskCount, color: '#F97316' },
    { name: 'Low Risk', value: metrics.lowRiskCount, color: '#22C55E' },
  ];

  const scanTypeData = [
    { name: 'URL Scans', count: metrics.totalUrlScans, fill: '#00D9FF' },
    { name: 'Message Scans', count: metrics.totalMessageScans, fill: '#3B82F6' },
  ];

  // Build real chronological scan activity grouped by day from actual history entries
  const activityByDayMap = new Map<string, { date: string; url: number; message: number; total: number }>();
  const chronological = [...history].reverse();
  for (const item of chronological) {
    const day = new Date(item.timestamp).toLocaleDateString(undefined, {
      month: 'short',
      day: '2-digit',
    });
    const current = activityByDayMap.get(day) ?? { date: day, url: 0, message: 0, total: 0 };
    if (item.scanType === 'url') current.url += 1;
    else current.message += 1;
    current.total += 1;
    activityByDayMap.set(day, current);
  }
  const activityTimeline = Array.from(activityByDayMap.values());

  return (
    <div className="space-y-6">
      {/* Hero Operations Banner */}
      <section className="glass-panel-highlight rounded-2xl p-6 sm:p-7">
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="max-w-2xl">
            <div className="text-xs font-semibold tracking-wide text-[#00D9FF]">
              SECURITY OPERATIONS OVERVIEW
            </div>
            <h2 className="mt-2 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
              Detect Threats. Protect Digital Identity.
            </h2>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
              Analyze suspicious URLs with deterministic lexical heuristics and live VirusTotal API v3
              intelligence, or inspect SMS, email, and WhatsApp messages locally without exposing
              private text externally.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('url-scanner')}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-[#00D9FF] to-blue-600 px-4 py-2.5 text-sm font-semibold text-[#080D19] transition-opacity hover:opacity-95 whitespace-nowrap"
            >
              <Globe className="h-4 w-4" />
              <span>Scan URL</span>
              <ArrowRight className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('message-scanner')}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#101827] px-4 py-2.5 text-sm font-medium text-slate-100 hover:border-[#00D9FF]/50 hover:text-white whitespace-nowrap"
            >
              <MessageSquareWarning className="h-4 w-4 text-[#00D9FF]" />
              <span>Scan Message</span>
            </button>
          </div>
        </div>
      </section>

      {/* 5 Real KPI Cards */}
      <section aria-label="Scan Statistics" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="glass-panel rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total URL Scans</span>
            <Globe className="h-4 w-4 text-[#00D9FF]" />
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-white tabular-nums">
            {metrics.totalUrlScans}
          </div>
          <div className="mt-1 text-xs text-slate-400">Heuristic + VT v3</div>
        </div>

        <div className="glass-panel rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Message Scans</span>
            <MessageSquareWarning className="h-4 w-4 text-blue-400" />
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-white tabular-nums">
            {metrics.totalMessageScans}
          </div>
          <div className="mt-1 text-xs text-slate-400">Local pattern engine</div>
        </div>

        <div className="glass-panel rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>High-Risk Detections</span>
            <ShieldX className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-red-400 tabular-nums">
            {metrics.highRiskCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Score 60–100</div>
        </div>

        <div className="glass-panel rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Medium-Risk Detections</span>
            <AlertTriangle className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-orange-400 tabular-nums">
            {metrics.mediumRiskCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Score 30–59</div>
        </div>

        <div className="glass-panel rounded-xl p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Low-Risk Detections</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-emerald-400 tabular-nums">
            {metrics.lowRiskCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Score 0–29</div>
        </div>
      </section>

      {/* Empty State or Real Data Charts */}
      {history.length === 0 ? (
        <section className="glass-panel rounded-2xl p-10 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-[#00D9FF]/30 bg-[#00D9FF]/10">
            <Activity className="h-6 w-6 text-[#00D9FF]" />
          </div>
          <h3 className="mt-4 font-display text-lg font-semibold text-white">
            No Security Scans Recorded Yet
          </h3>
          <p className="mx-auto mt-2 max-w-lg text-sm text-slate-300">
            Dashboard charts, risk distributions, and activity logs populate strictly from real scans
            you execute. Run your first URL or message inspection to begin monitoring threats.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('url-scanner')}
              className="rounded-lg bg-[#00D9FF] px-4 py-2 text-sm font-semibold text-[#080D19] hover:opacity-95"
            >
              Launch URL Scanner
            </button>
            <button
              type="button"
              onClick={() => onNavigate('message-scanner')}
              className="rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2 text-sm font-medium text-slate-200 hover:text-white"
            >
              Launch Message Scanner
            </button>
          </div>
        </section>
      ) : (
        <>
          {/* Charts Grid */}
          <section className="grid gap-6 lg:grid-cols-3">
            {/* Risk Distribution Donut */}
            <div className="glass-panel rounded-xl p-5">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-white">
                  Risk Distribution
                </h3>
                <span className="font-mono text-xs text-slate-400 tabular-nums">
                  {metrics.totalScans} total
                </span>
              </div>
              <div className="mt-4 h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskDistributionData.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={78}
                      paddingAngle={3}
                    >
                      {riskDistributionData
                        .filter((d) => d.value > 0)
                        .map((entry) => (
                          <Cell key={entry.name} fill={entry.color} stroke="none" />
                        ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0D1526',
                        borderColor: '#1E293B',
                        borderRadius: '8px',
                        color: '#F8FAFC',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-2 flex items-center justify-center gap-4 text-xs text-slate-300">
                {riskDistributionData.map((d) => (
                  <div key={d.name} className="flex items-center gap-1.5">
                    <span
                      className="h-2.5 w-2.5 rounded-xs"
                      style={{ backgroundColor: d.color }}
                    />
                    <span>{d.name}</span>
                    <span className="font-mono text-slate-400 tabular-nums">({d.value})</span>
                  </div>
                ))}
              </div>
            </div>

            {/* URL vs Message Scans */}
            <div className="glass-panel rounded-xl p-5">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-white">
                  URL vs Message Scans
                </h3>
                <span className="text-xs text-slate-400">By vector</span>
              </div>
              <div className="mt-4 h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={scanTypeData} margin={{ top: 10, right: 10, left: -16, bottom: 0 }}>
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
                    <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={64}>
                      {scanTypeData.map((entry) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Scan Activity Timeline */}
            <div className="glass-panel rounded-xl p-5">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-white">
                  Scan Activity
                </h3>
                <span className="text-xs text-slate-400">Daily volume</span>
              </div>
              <div className="mt-4 h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={activityTimeline}
                    margin={{ top: 10, right: 10, left: -16, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="cyanArea" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#00D9FF" stopOpacity={0.45} />
                        <stop offset="95%" stopColor="#00D9FF" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="date" stroke="#94A3B8" fontSize={12} />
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
                    <Area
                      type="monotone"
                      dataKey="total"
                      name="Total Scans"
                      stroke="#00D9FF"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#cyanArea)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>

          {/* Recent Activity Table */}
          <section className="glass-panel rounded-xl overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-[#00D9FF]" />
                <h3 className="font-display text-base font-semibold text-white">
                  Recent Scan Activity
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="text-xs font-medium text-[#00D9FF] hover:underline"
              >
                View full history
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800/80 text-xs text-slate-400">
                  <tr>
                    <th className="px-5 py-3 font-medium">Scan Type</th>
                    <th className="px-5 py-3 font-medium">Submitted Item (Masked)</th>
                    <th className="px-5 py-3 font-medium text-right">Risk Score</th>
                    <th className="px-5 py-3 font-medium">Classification</th>
                    <th className="px-5 py-3 font-medium">Date & Time</th>
                    <th className="px-5 py-3 font-medium text-right">Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {history.slice(0, 8).map((entry) => {
                    const palette = getRiskPalette(entry.classification);
                    return (
                      <tr
                        key={entry.scanId}
                        className="hover:bg-slate-800/35 transition-colors"
                      >
                        <td className="px-5 py-3 font-mono text-xs text-slate-300 uppercase">
                          {entry.scanType}
                        </td>
                        <td className="px-5 py-3 font-mono text-xs text-slate-200 max-w-xs truncate">
                          {entry.maskedTarget}
                        </td>
                        <td className="px-5 py-3 text-right font-mono font-semibold text-slate-100 tabular-nums">
                          {entry.finalScore}/100
                        </td>
                        <td className="px-5 py-3">
                          <span
                            className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${palette.border} ${palette.surface} ${palette.text}`}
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
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
