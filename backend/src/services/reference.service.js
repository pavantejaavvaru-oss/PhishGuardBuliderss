import { getReferenceDb } from '../db/reference.db.js';

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'account',
  'update', 'confirm', 'suspend', 'wallet', 'password', 'billing', 'auth',
];

function analyzeUrlParts(row) {
  const suspiciousParts = [];
  if (row.scheme === 'http') suspiciousParts.push('scheme');
  if (row.has_ip_host || (row.host && row.host.split('.').length >= 4)) suspiciousParts.push('host');
  if (row.path && SUSPICIOUS_KEYWORDS.some((k) => row.path.toLowerCase().includes(k))) {
    suspiciousParts.push('path');
  }
  if (row.query && (row.query.includes('http') || SUSPICIOUS_KEYWORDS.some((k) => row.query.toLowerCase().includes(k)))) {
    suspiciousParts.push('query');
  }
  return {
    scheme: row.scheme,
    host: row.host,
    path: row.path,
    query: row.query,
    suspiciousParts,
  };
}

export function listReferenceExamples({
  search = '',
  riskLevel = '',
  pattern = '',
  page = 1,
  pageSize = 20,
} = {}) {
  const db = getReferenceDb();
  if (!db) {
    return {
      available: false,
      label: 'Synthetic training examples',
      items: [],
      total: 0,
      page: 1,
      pageSize,
      totalPages: 0,
      filters: { riskLevels: [], patterns: [] },
    };
  }

  const clauses = [];
  const params = [];

  if (search && search.trim()) {
    clauses.push('(url LIKE ? OR notes LIKE ? OR host LIKE ?)');
    const q = `%${search.trim()}%`;
    params.push(q, q, q);
  }
  if (riskLevel && riskLevel.trim()) {
    clauses.push('risk_level = ?');
    params.push(riskLevel.trim());
  }
  if (pattern && pattern.trim()) {
    clauses.push('pattern = ?');
    params.push(pattern.trim());
  }

  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const safePageSize = Math.min(100, Math.max(1, Number(pageSize) || 20));
  const safePage = Math.max(1, Number(page) || 1);
  const offset = (safePage - 1) * safePageSize;

  const totalRow = db.prepare(`SELECT COUNT(*) as cnt FROM reference_urls ${where}`).get(...params);
  const total = totalRow?.cnt || 0;

  const rows = db
    .prepare(`SELECT * FROM reference_urls ${where} ORDER BY id ASC LIMIT ? OFFSET ?`)
    .all(...params, safePageSize, offset);

  const riskLevels = db
    .prepare('SELECT DISTINCT risk_level FROM reference_urls ORDER BY risk_level ASC')
    .all()
    .map((r) => r.risk_level);

  const patterns = db
    .prepare('SELECT DISTINCT pattern FROM reference_urls ORDER BY pattern ASC')
    .all()
    .map((r) => r.pattern);

  return {
    available: true,
    label: 'Synthetic training examples',
    items: rows.map((r) => ({
      id: r.id,
      url: r.url,
      label: r.label,
      riskLevel: r.risk_level,
      pattern: r.pattern,
      isSynthetic: Boolean(r.is_synthetic),
      notes: r.notes,
      parts: analyzeUrlParts(r),
    })),
    total,
    page: safePage,
    pageSize: safePageSize,
    totalPages: Math.ceil(total / safePageSize),
    filters: { riskLevels, patterns },
  };
}

export function findSimilarReferenceExamples({
  isIpHost = false,
  hasBrandLookalike = false,
  hasKeywords = false,
  hasPath = false,
  hasParams = false,
  limit = 3,
} = {}) {
  const db = getReferenceDb();
  if (!db) return [];

  const rows = db.prepare('SELECT * FROM reference_urls LIMIT 900').all();
  const scored = rows.map((r) => {
    let score = 0;
    const matchedFeatures = [];
    if (isIpHost && r.has_ip_host) {
      score += 3;
      matchedFeatures.push('IP host');
    }
    if (hasBrandLookalike && (r.pattern.includes('brand') || r.pattern.includes('typo'))) {
      score += 3;
      matchedFeatures.push('Brand lookalike');
    }
    if (hasKeywords && r.has_keywords) {
      score += 2;
      matchedFeatures.push('Keywords');
    }
    if (hasPath && r.path && r.path !== '/') {
      score += 1;
      matchedFeatures.push('Path');
    }
    if (hasParams && r.has_params) {
      score += 2;
      matchedFeatures.push('Parameters');
    }
    return { row: r, score, matchedFeatures };
  });

  return scored
    .filter((s) => s.score > 0)
    .sort((a, b) => b.score - a.score || a.row.id - b.row.id)
    .slice(0, limit)
    .map(({ row, matchedFeatures }) => ({
      id: row.id,
      url: row.url,
      label: row.label,
      riskLevel: row.risk_level,
      pattern: row.pattern,
      isSynthetic: true,
      notes: row.notes,
      matchedFeatures,
    }));
}
