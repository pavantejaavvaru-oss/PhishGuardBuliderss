import type { RiskLevel } from '../types';

const BAND_LABELS: Record<string, string> = {
  safe: 'Safe',
  low: 'Low',
  medium: 'Medium',
  suspicious: 'Medium',
  high: 'High',
  critical: 'Critical',
};

export function RiskBadge({ level, score }: { level: RiskLevel | string; score?: number }) {
  const label = BAND_LABELS[level] || 'Safe';
  const cls = `badge badge-${level}`;

  return (
    <span className={cls}>
      <span>{label}</span>
      {typeof score === 'number' && <span className="mono">({score})</span>}
    </span>
  );
}
