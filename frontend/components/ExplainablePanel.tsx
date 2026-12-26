import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from 'lucide-react';
import type { ExplainableResult, IndicatorItem } from '../types';
import { RiskBadge } from './RiskBadge';

export const RISK_BAND_ADVICE: Record<string, string> = {
  safe: 'No strong phishing indicators were found in available checks. Still verify the domain before entering sensitive information.',
  low: 'Minor risk signals detected. Double-check the sender and domain spelling before proceeding.',
  medium: 'Moderate phishing risk signals found. Avoid entering credentials until you verify the link through an official channel.',
  suspicious: 'Moderate phishing risk signals found. Avoid entering credentials until you verify the link through an official channel.',
  high: 'Multiple high-risk indicators detected. Do not enter passwords, OTPs, or payment details on this site.',
  critical: 'Severe phishing risk detected. Stop and do not open or submit any information on this URL.',
};

function IndicatorCard({ ind }: { ind: IndicatorItem }) {
  const isTriggered = ind.status === 'triggered';
  const isUnavailable = ind.status === 'unavailable' || ind.status === 'not checked';
  return (
    <div
      className="card-elevated"
      style={{
        borderColor: isTriggered
          ? 'var(--color-high)'
          : isUnavailable
          ? 'var(--border-color)'
          : 'var(--color-safe)',
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {isTriggered ? (
            <AlertTriangle size={15} color="var(--risk-high-text)" />
          ) : isUnavailable ? (
            <HelpCircle size={15} color="var(--text-secondary)" />
          ) : (
            <CheckCircle2 size={15} color="var(--green-muted)" />
          )}
          <span style={{ fontWeight: 600, fontSize: 13.5 }}>{ind.name}</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span
            className={`badge ${
              isTriggered ? 'badge-high' : isUnavailable ? '' : 'badge-low'
            }`}
          >
            {isTriggered ? 'Triggered' : isUnavailable ? 'Not Checked' : 'Clear'}
          </span>
          <span className="badge mono">
            +{ind.riskContribution} / {ind.maxContribution} pts
          </span>
          <span className="badge">
            Confidence: {ind.confidence}
          </span>
        </div>
      </div>

      <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
        {ind.explanation}
      </p>

      {ind.evidence && ind.evidence.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {ind.evidence.map((ev, idx) => (
            <span
              key={idx}
              className="mono"
              style={{
                fontSize: 11.5,
                padding: '3px 8px',
                borderRadius: 4,
                background: 'var(--bg-main)',
                border: '1px solid var(--border-color)',
                color: 'var(--text-secondary)',
                overflowWrap: 'anywhere',
              }}
            >
              {ev}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function ExplainablePanel({ result }: { result: ExplainableResult }) {
  const barColor =
    result.riskLevel === 'critical'
      ? 'var(--color-critical)'
      : result.riskLevel === 'high'
      ? 'var(--color-high)'
      : result.riskLevel === 'medium' || result.riskLevel === 'suspicious'
      ? 'var(--color-medium)'
      : result.riskLevel === 'low'
      ? 'var(--color-low)'
      : 'var(--color-safe)';

  const advice = RISK_BAND_ADVICE[result.riskLevel] || RISK_BAND_ADVICE.safe;
  const triggered = result.indicators.filter((i) => i.status === 'triggered');
  const notChecked = result.indicators.filter((i) => i.status === 'not checked' || i.status === 'unavailable');
  const clear = result.indicators.filter((i) => i.status === 'clear');

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="card-title">
            <ShieldAlert size={16} color="var(--green-muted)" />
            Explainable Phishing Detection
          </h3>
          <p className="card-subtitle">
            {triggered.length} triggered · {notChecked.length} not checked · {clear.length} clear (of {result.totalIndicators})
          </p>
        </div>
        <RiskBadge level={result.riskLevel} score={result.riskScore} />
      </div>

      {/* Visual Risk Breakdown + Clear Band Advice */}
      <div className="card-elevated" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 13 }}>
          <span style={{ color: 'var(--text-secondary)' }}>Heuristic Risk Score Breakdown</span>
          <span className="mono" style={{ fontWeight: 600 }}>{result.riskScore} / 100</span>
        </div>
        <div className="progress-track">
          <div
            className="progress-fill"
            style={{ width: `${result.riskScore}%`, backgroundColor: barColor }}
          />
        </div>
        <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-primary)', lineHeight: 1.45 }}>
          Advice: {advice}
        </div>
        <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.45 }}>
          {result.heuristicDisclaimer}
        </div>
      </div>

      {/* Triggered Indicators First (always visible) */}
      {triggered.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {triggered.map((ind) => (
            <IndicatorCard key={ind.id} ind={ind} />
          ))}
        </div>
      )}

      {/* Not Checked Indicators (always visible) */}
      {notChecked.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {notChecked.map((ind) => (
            <IndicatorCard key={ind.id} ind={ind} />
          ))}
        </div>
      )}

      {/* Clear Indicators (collapsed by default) */}
      {clear.length > 0 && (
        <details className="card-elevated" style={{ cursor: 'pointer' }}>
          <summary style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-secondary)', padding: '2px 0' }}>
            Show {clear.length} clear indicator(s)
          </summary>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 12 }}>
            {clear.map((ind) => (
              <IndicatorCard key={ind.id} ind={ind} />
            ))}
          </div>
        </details>
      )}
    </div>
  );
}
