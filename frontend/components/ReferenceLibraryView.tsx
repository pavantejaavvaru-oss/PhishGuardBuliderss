import { useEffect, useState } from 'react';
import { BookOpen, ChevronLeft, ChevronRight, Search } from 'lucide-react';

interface ReferencePart {
  scheme: string;
  host: string;
  path: string;
  query: string;
  suspiciousParts: string[];
}

interface ReferenceItem {
  id: number;
  url: string;
  label: number;
  riskLevel: string;
  pattern: string;
  isSynthetic: boolean;
  notes: string;
  parts: ReferencePart;
}

export function ReferenceLibraryView() {
  const [items, setItems] = useState<ReferenceItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [search, setSearch] = useState('');
  const [riskLevel, setRiskLevel] = useState('');
  const [pattern, setPattern] = useState('');
  const [filters, setFilters] = useState<{ riskLevels: string[]; patterns: string[] }>({
    riskLevels: [],
    patterns: [],
  });
  const [available, setAvailable] = useState(true);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    const params = new URLSearchParams({
      search,
      riskLevel,
      pattern,
      page: String(page),
      pageSize: '20',
    });
    fetch(`/api/reference?${params.toString()}`, {
      credentials: 'include',
      signal: controller.signal,
    })
      .then((r) => r.json())
      .then((data) => {
        setAvailable(Boolean(data.available));
        setItems(data.items || []);
        setTotal(data.total || 0);
        setTotalPages(data.totalPages || 1);
        if (data.filters) setFilters(data.filters);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, [search, riskLevel, pattern, page]);

  const partStyle = (isSuspicious: boolean) => ({
    padding: '2px 6px',
    borderRadius: 4,
    border: `1px solid ${isSuspicious ? 'var(--risk-high-border)' : 'var(--border-color)'}`,
    background: isSuspicious ? 'var(--risk-high-bg)' : 'var(--bg-main)',
    color: isSuspicious ? 'var(--risk-high-text)' : 'var(--text-secondary)',
    fontSize: 11.5,
  });

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="card-title">
            <BookOpen size={16} color="var(--green-muted)" />
            Reference Library — Synthetic training examples
          </h3>
          <p className="card-subtitle">
            Read-only synthetic dataset examples for educational inspection. URLs are shown as plain text only and are never used as a blocklist or counted in statistics.
          </p>
        </div>
        <span className="badge">{total} example(s)</span>
      </div>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <div style={{ position: 'relative', flex: '1 1 220px' }}>
          <Search size={14} style={{ position: 'absolute', left: 10, top: 11, color: 'var(--text-secondary)' }} />
          <input
            className="input"
            style={{ paddingLeft: 30, width: '100%' }}
            placeholder="Search synthetic URL, host, or notes..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
        </div>
        <select
          className="input"
          value={riskLevel}
          onChange={(e) => {
            setPage(1);
            setRiskLevel(e.target.value);
          }}
        >
          <option value="">All Levels</option>
          {filters.riskLevels.map((lvl) => (
            <option key={lvl} value={lvl}>
              {lvl}
            </option>
          ))}
        </select>
        <select
          className="input"
          value={pattern}
          onChange={(e) => {
            setPage(1);
            setPattern(e.target.value);
          }}
        >
          <option value="">All Patterns</option>
          {filters.patterns.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
      </div>

      {!available ? (
        <p className="card-subtitle">
          Reference database (`reference.sqlite`) is not yet imported. Run `python python/import_csv.py` in `backend/`.
        </p>
      ) : loading ? (
        <p className="card-subtitle">Loading synthetic training examples...</p>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {items.map((item) => {
            const sus = new Set(item.parts.suspiciousParts || []);
            return (
              <div key={item.id} className="card-elevated" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <span className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all', userSelect: 'text' }}>
                    {item.url}
                  </span>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <span className="badge">{item.riskLevel}</span>
                    <span className="badge">{item.pattern}</span>
                    <span className="badge">Synthetic</span>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span className="mono" style={partStyle(sus.has('scheme'))}>
                    scheme: {item.parts.scheme || 'none'}
                  </span>
                  <span className="mono" style={partStyle(sus.has('host'))}>
                    host: {item.parts.host || 'none'}
                  </span>
                  <span className="mono" style={partStyle(sus.has('path'))}>
                    path: {item.parts.path || '/'}
                  </span>
                  {item.parts.query && (
                    <span className="mono" style={partStyle(sus.has('query'))}>
                      query: ?{item.parts.query}
                    </span>
                  )}
                </div>
                {item.notes && (
                  <p style={{ margin: 0, fontSize: 12, color: 'var(--text-secondary)' }}>{item.notes}</p>
                )}
              </div>
            );
          })}
        </div>
      )}

      {totalPages > 1 && (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <button
            className="btn"
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            <ChevronLeft size={14} /> Previous
          </button>
          <span className="mono" style={{ fontSize: 12 }}>
            Page {page} of {totalPages}
          </span>
          <button
            className="btn"
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          >
            Next <ChevronRight size={14} />
          </button>
        </div>
      )}
    </div>
  );
}
