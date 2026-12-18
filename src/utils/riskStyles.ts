import type { IndicatorSeverity, RiskLevel } from '../types/phishguard.ts';

export function getRiskPalette(level: RiskLevel) {
  switch (level) {
    case 'HIGH RISK':
      return {
        text: 'text-red-400',
        border: 'border-red-500/35',
        surface: 'bg-red-500/10',
        bar: 'bg-red-500',
        hex: '#EF4444',
        label: 'HIGH RISK',
      };
    case 'MEDIUM RISK':
      return {
        text: 'text-orange-400',
        border: 'border-orange-500/35',
        surface: 'bg-orange-500/10',
        bar: 'bg-orange-500',
        hex: '#F97316',
        label: 'MEDIUM RISK',
      };
    case 'LOW RISK':
    default:
      return {
        text: 'text-emerald-400',
        border: 'border-emerald-500/35',
        surface: 'bg-emerald-500/10',
        bar: 'bg-emerald-500',
        hex: '#22C55E',
        label: 'LOW RISK',
      };
  }
}

export function getSeverityStyle(severity: IndicatorSeverity) {
  switch (severity) {
    case 'HIGH':
      return 'text-red-400 border-red-500/30 bg-red-500/10';
    case 'MEDIUM':
      return 'text-orange-400 border-orange-500/30 bg-orange-500/10';
    case 'LOW':
    default:
      return 'text-cyan-300 border-cyan-500/30 bg-cyan-500/10';
  }
}

export function formatTimestamp(isoString: string): string {
  try {
    const date = new Date(isoString);
    return date.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoString;
  }
}
