import { BookOpen } from 'lucide-react';

export interface SimilarExample {
  id: number;
  url: string;
  label: number;
  riskLevel: string;
  pattern: string;
  isSynthetic: boolean;
  notes: string;
  matchedFeatures: string[];
}

export function SimilarExamplesPanel({ examples }: { examples?: SimilarExample[] }) {
  if (!examples || examples.length === 0) return null;

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="card-title">
            <BookOpen size={16} color="var(--green-muted)" />
            Similar Synthetic Training Examples
          </h3>
          <p className="card-subtitle">
            Up to 3 reference patterns matched by extracted URL features (plain text only, not counted in stats).
          </p>
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {examples.map((ex) => (
          <div key={ex.id} className="card-elevated" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <span className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all' }}>
                {ex.url}
              </span>
              <div style={{ display: 'flex', gap: 6 }}>
                <span className="badge">{ex.riskLevel}</span>
                <span className="badge">{ex.pattern}</span>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {ex.matchedFeatures.map((feat) => (
                <span key={feat} className="badge">
                  Matched: {feat}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
