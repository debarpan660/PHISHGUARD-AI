import { AlertTriangle, ShieldCheck, ShieldX } from 'lucide-react';
import type { RiskLevel } from '../types/phishguard.ts';
import { getRiskPalette } from '../utils/riskStyles.ts';

interface RiskGaugeProps {
  score: number;
  classification: RiskLevel;
  title: string;
  subtitle?: string;
}

export function RiskGauge({ score, classification, title, subtitle }: RiskGaugeProps) {
  const palette = getRiskPalette(classification);
  const clamped = Math.min(100, Math.max(0, Math.round(score)));

  const Icon =
    classification === 'HIGH RISK'
      ? ShieldX
      : classification === 'MEDIUM RISK'
        ? AlertTriangle
        : ShieldCheck;

  return (
    <div className="glass-panel rounded-xl p-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="text-xs font-medium text-slate-400">{title}</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className={`font-mono text-3xl font-bold tabular-nums ${palette.text}`}>
              {clamped}
            </span>
            <span className="font-mono text-sm text-slate-400 tabular-nums">/ 100</span>
          </div>
        </div>
        <div
          className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold whitespace-nowrap ${palette.border} ${palette.surface} ${palette.text}`}
        >
          <Icon className="h-4 w-4 shrink-0" />
          <span>{classification}</span>
        </div>
      </div>

      <div className="mt-4">
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
          <div
            className={`h-full rounded-full transition-all duration-300 ${palette.bar}`}
            style={{ width: `${Math.max(4, clamped)}%` }}
          />
        </div>
        <div className="mt-1.5 flex justify-between font-mono text-[11px] text-slate-500 tabular-nums">
          <span>0 Low</span>
          <span>30 Medium</span>
          <span>60 High</span>
          <span>100</span>
        </div>
      </div>

      {subtitle && <p className="mt-3 text-xs leading-relaxed text-slate-300">{subtitle}</p>}
    </div>
  );
}
