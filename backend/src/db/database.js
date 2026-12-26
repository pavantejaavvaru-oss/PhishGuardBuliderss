import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(import.meta.dirname, '..', '..', 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DEFAULT_DB_PATH = path.join(DATA_DIR, 'phishguard.db');
const DB_PATH = process.env.DB_PATH ? path.resolve(process.env.DB_PATH) : DEFAULT_DB_PATH;
if (process.env.DB_PATH) {
  const testDir = path.dirname(DB_PATH);
  if (!fs.existsSync(testDir)) fs.mkdirSync(testDir, { recursive: true });
}
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    submitted_domain TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    subdomains_json TEXT NOT NULL,
    protocol TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'suspicious', 'high', 'safe', 'medium', 'critical')),
    is_demo INTEGER NOT NULL DEFAULT 0,
    dns_json TEXT NOT NULL,
    ip_intel_json TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    threat_intel_json TEXT NOT NULL,
    relationship_graph_json TEXT NOT NULL,
    redirect_info_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(submitted_domain);
  CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

  CREATE TABLE IF NOT EXISTS scan_indicators (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    user_id TEXT,
    indicator_id TEXT NOT NULL,
    name TEXT NOT NULL,
    detected INTEGER NOT NULL,
    status TEXT NOT NULL,
    risk_contribution INTEGER NOT NULL,
    max_contribution INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_scan_indicators_scan ON scan_indicators(scan_id);
  CREATE INDEX IF NOT EXISTS idx_scan_indicators_user ON scan_indicators(user_id);

  CREATE TABLE IF NOT EXISTS domain_observations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    user_id TEXT,
    domain TEXT NOT NULL,
    a_records_json TEXT NOT NULL,
    aaaa_records_json TEXT NOT NULL,
    ips_json TEXT NOT NULL,
    asn TEXT,
    hosting_provider TEXT,
    domain_reputation TEXT,
    ip_reputation TEXT,
    threat_intel_summary TEXT,
    risk_score INTEGER NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_obs_domain_time ON domain_observations(domain, observed_at DESC);

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

// Safe migrations for existing databases created before user_id was added
function ensureColumn(table, column, typeDef) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${typeDef}`);
  }
}

ensureColumn('scans', 'user_id', 'TEXT');
ensureColumn('domain_observations', 'user_id', 'TEXT');
ensureColumn('users', 'provider', 'TEXT');
ensureColumn('users', 'provider_id', 'TEXT');
ensureColumn('users', 'avatar_url', 'TEXT');
db.exec(`
  CREATE UNIQUE INDEX IF NOT EXISTS idx_users_provider_id ON users(provider, provider_id) WHERE provider IS NOT NULL AND provider_id IS NOT NULL;
`);

// Migrate scans table if it still has the old 3-band CHECK constraint
const scansSqlRow = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'").get();
if (scansSqlRow && scansSqlRow.sql && !scansSqlRow.sql.includes("'critical'")) {
  db.exec(`
    PRAGMA foreign_keys = OFF;
    BEGIN TRANSACTION;
    CREATE TABLE scans_new (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      url TEXT NOT NULL,
      normalized_url TEXT NOT NULL,
      submitted_domain TEXT NOT NULL,
      root_domain TEXT NOT NULL,
      subdomains_json TEXT NOT NULL,
      protocol TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'suspicious', 'high', 'safe', 'medium', 'critical')),
      is_demo INTEGER NOT NULL DEFAULT 0,
      dns_json TEXT NOT NULL,
      ip_intel_json TEXT NOT NULL,
      indicators_json TEXT NOT NULL,
      threat_intel_json TEXT NOT NULL,
      relationship_graph_json TEXT NOT NULL,
      redirect_info_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    INSERT INTO scans_new (
      id, user_id, url, normalized_url, submitted_domain, root_domain, subdomains_json,
      protocol, risk_score, risk_level, is_demo, dns_json, ip_intel_json,
      indicators_json, threat_intel_json, relationship_graph_json, redirect_info_json, created_at
    )
    SELECT
      id, user_id, url, normalized_url, submitted_domain, root_domain, subdomains_json,
      protocol, risk_score, risk_level, is_demo, dns_json, ip_intel_json,
      indicators_json, threat_intel_json, relationship_graph_json, redirect_info_json, created_at
    FROM scans;
    DROP TABLE scans;
    ALTER TABLE scans_new RENAME TO scans;
    CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(submitted_domain);
    CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
    COMMIT;
    PRAGMA foreign_keys = ON;
  `);
}

db.exec(`
  CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_scans_user_level ON scans(user_id, risk_level);
  CREATE INDEX IF NOT EXISTS idx_obs_user_domain_time ON domain_observations(user_id, domain, observed_at DESC);
  CREATE INDEX IF NOT EXISTS idx_scan_indicators_user_det ON scan_indicators(user_id, detected, indicator_id);
`);

const DEFAULT_SETTINGS = {
  virustotal_api_key: '',
  abuseipdb_api_key: '',
  safe_browsing_api_key: '',
  ipinfo_token: '',
  dns_timeout_ms: '4000',
  api_timeout_ms: '5000',
};

// Remove legacy demo records and demo_mode_enabled setting (Phase 5: Live data only)
db.prepare('DELETE FROM domain_observations WHERE is_demo = 1').run();
db.prepare('DELETE FROM scans WHERE is_demo = 1').run();
db.prepare("DELETE FROM settings WHERE key = 'demo_mode_enabled'").run();

const insertDefaultSetting = db.prepare(`
  INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)
`);
const now = new Date().toISOString();
for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
  insertDefaultSetting.run(key, value, now);
}

export function getSetting(key) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : '';
}

export function setSetting(key, value) {
  db.prepare(`
    INSERT INTO settings (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(key, String(value ?? ''), new Date().toISOString());
}

export function getPublicSettings() {
  const rows = db.prepare('SELECT key, value, updated_at FROM settings').all();
  const map = {};
  for (const row of rows) {
    if (row.key.endsWith('_api_key') || row.key.endsWith('_token')) {
      const val = row.value || '';
      map[row.key] = {
        configured: val.length > 0,
        masked: val.length > 4 ? `${'•'.repeat(8)}${val.slice(-4)}` : val.length > 0 ? '••••' : '',
        updatedAt: row.updated_at,
      };
    } else {
      map[row.key] = row.value;
    }
  }
  return map;
}

export function saveScanRecord(record) {
  const stmt = db.prepare(`
    INSERT INTO scans (
      id, user_id, url, normalized_url, submitted_domain, root_domain, subdomains_json,
      protocol, risk_score, risk_level, is_demo, dns_json, ip_intel_json,
      indicators_json, threat_intel_json, relationship_graph_json, redirect_info_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    record.id,
    record.userId || null,
    record.url,
    record.normalizedUrl,
    record.submittedDomain,
    record.rootDomain,
    JSON.stringify(record.subdomains),
    record.protocol,
    record.riskScore,
    record.riskLevel,
    record.isDemo ? 1 : 0,
    JSON.stringify(record.dns),
    JSON.stringify(record.ipIntel),
    JSON.stringify(record.indicators),
    JSON.stringify(record.threatIntel),
    JSON.stringify(record.relationshipGraph),
    JSON.stringify(record.redirectInfo),
    record.createdAt
  );

  const indList = record.indicators?.indicators || [];
  if (indList.length > 0) {
    const indStmt = db.prepare(`
      INSERT INTO scan_indicators (
        id, scan_id, user_id, indicator_id, name, detected, status,
        risk_contribution, max_contribution, confidence, explanation, evidence_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const ind of indList) {
      indStmt.run(
        `${record.id}:${ind.id}`,
        record.id,
        record.userId || null,
        ind.id,
        ind.name,
        ind.detected ? 1 : 0,
        ind.status,
        ind.riskContribution || 0,
        ind.maxContribution || 0,
        ind.confidence || 'medium',
        ind.explanation || '',
        JSON.stringify(ind.evidence || [])
      );
    }
  }
}

export function saveObservationRecord(obs) {
  const stmt = db.prepare(`
    INSERT INTO domain_observations (
      id, scan_id, user_id, domain, a_records_json, aaaa_records_json, ips_json,
      asn, hosting_provider, domain_reputation, ip_reputation,
      threat_intel_summary, risk_score, is_demo, observed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    obs.id,
    obs.scanId,
    obs.userId || null,
    obs.domain,
    JSON.stringify(obs.aRecords),
    JSON.stringify(obs.aaaaRecords),
    JSON.stringify(obs.ips),
    obs.asn || null,
    obs.hostingProvider || null,
    obs.domainReputation || 'unavailable',
    obs.ipReputation || 'unavailable',
    obs.threatIntelSummary || 'No external threat intelligence configured',
    obs.riskScore,
    obs.isDemo ? 1 : 0,
    obs.observedAt
  );
}

export function hydrateScanRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    userId: row.user_id || null,
    url: row.url,
    normalizedUrl: row.normalized_url,
    submittedDomain: row.submitted_domain,
    rootDomain: row.root_domain,
    subdomains: JSON.parse(row.subdomains_json),
    protocol: row.protocol,
    riskScore: row.risk_score,
    riskLevel: row.risk_level,
    isDemo: Boolean(row.is_demo),
    dns: JSON.parse(row.dns_json),
    ipIntel: JSON.parse(row.ip_intel_json),
    indicators: JSON.parse(row.indicators_json),
    threatIntel: JSON.parse(row.threat_intel_json),
    relationshipGraph: JSON.parse(row.relationship_graph_json),
    redirectInfo: JSON.parse(row.redirect_info_json),
    createdAt: row.created_at,
  };
}

export function getScanById(id, userId = null) {
  const row = userId
    ? db.prepare('SELECT * FROM scans WHERE id = ? AND user_id = ?').get(id, userId)
    : db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
  return hydrateScanRow(row);
}

export function listScans({ limit = 50, offset = 0, includeDemo = true, userId = null } = {}) {
  const clauses = [];
  const params = [];
  if (userId) {
    clauses.push('user_id = ?');
    params.push(userId);
  }
  if (!includeDemo) {
    clauses.push('is_demo = 0');
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const sql = `SELECT * FROM scans ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`;
  return db.prepare(sql).all(...params, limit, offset).map(hydrateScanRow);
}

export function countScans({ userId = null } = {}) {
  const row = userId
    ? db.prepare('SELECT COUNT(*) as cnt FROM scans WHERE user_id = ?').get(userId)
    : db.prepare('SELECT COUNT(*) as cnt FROM scans').get();
  return row?.cnt || 0;
}

export function getDashboardAggregations(userId) {
  const totalRow = db
    .prepare('SELECT COUNT(*) as cnt FROM scans WHERE user_id = ?')
    .get(userId);
  const totalScans = totalRow?.cnt || 0;

  const bandRows = db
    .prepare('SELECT risk_level, COUNT(*) as cnt FROM scans WHERE user_id = ? GROUP BY risk_level')
    .all(userId);
  const bands = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const r of bandRows) {
    if (r.risk_level === 'suspicious') bands.medium += r.cnt;
    else if (Object.prototype.hasOwnProperty.call(bands, r.risk_level)) {
      bands[r.risk_level] += r.cnt;
    }
  }

  const todayPrefix = new Date().toISOString().slice(0, 10);
  const todayRow = db
    .prepare('SELECT COUNT(*) as cnt FROM scans WHERE user_id = ? AND created_at LIKE ?')
    .get(userId, `${todayPrefix}%`);
  const scansToday = todayRow?.cnt || 0;

  const startDay = new Date(Date.now() - 6 * 86400000).toISOString().slice(0, 10);
  const trendRows = db
    .prepare(`
      SELECT substr(created_at, 1, 10) as day, COUNT(*) as cnt
      FROM scans
      WHERE user_id = ? AND substr(created_at, 1, 10) >= ?
      GROUP BY day
      ORDER BY day ASC
    `)
    .all(userId, startDay);
  const trendMap = new Map();
  for (let i = 6; i >= 0; i--) {
    trendMap.set(new Date(Date.now() - i * 86400000).toISOString().slice(0, 10), 0);
  }
  for (const r of trendRows) {
    if (trendMap.has(r.day)) trendMap.set(r.day, r.cnt);
  }
  const sevenDayTrend = Array.from(trendMap.entries()).map(([date, count]) => ({ date, count }));

  return { totalScans, bands, scansToday, sevenDayTrend };
}

export function getObservationsByDomain(domain, userId = null) {
  const rows = userId
    ? db
        .prepare('SELECT * FROM domain_observations WHERE domain = ? AND user_id = ? ORDER BY observed_at ASC')
        .all(domain.toLowerCase(), userId)
    : db
        .prepare('SELECT * FROM domain_observations WHERE domain = ? ORDER BY observed_at ASC')
        .all(domain.toLowerCase());
  return rows.map((r) => ({
    id: r.id,
    scanId: r.scan_id,
    userId: r.user_id || null,
    domain: r.domain,
    aRecords: JSON.parse(r.a_records_json),
    aaaaRecords: JSON.parse(r.aaaa_records_json),
    ips: JSON.parse(r.ips_json),
    asn: r.asn,
    hostingProvider: r.hosting_provider,
    domainReputation: r.domain_reputation,
    ipReputation: r.ip_reputation,
    threatIntelSummary: r.threat_intel_summary,
    riskScore: r.risk_score,
    isDemo: Boolean(r.is_demo),
    observedAt: r.observed_at,
  }));
}

export function listObservedDomains(userId = null) {
  if (userId) {
    return db
      .prepare(`
        SELECT domain,
               COUNT(*) as observation_count,
               MAX(observed_at) as last_observed,
               MIN(observed_at) as first_observed,
               MAX(is_demo) as has_demo
        FROM domain_observations
        WHERE user_id = ?
        GROUP BY domain
        ORDER BY last_observed DESC
      `)
      .all(userId);
  }
  return db
    .prepare(`
      SELECT domain,
             COUNT(*) as observation_count,
             MAX(observed_at) as last_observed,
             MIN(observed_at) as first_observed,
             MAX(is_demo) as has_demo
      FROM domain_observations
      GROUP BY domain
      ORDER BY last_observed DESC
    `)
    .all();
}

export function deleteDemoRecords(userId = null) {
  if (userId) {
    db.prepare('DELETE FROM domain_observations WHERE is_demo = 1 AND user_id = ?').run(userId);
    db.prepare('DELETE FROM scans WHERE is_demo = 1 AND user_id = ?').run(userId);
    return;
  }
  db.prepare('DELETE FROM domain_observations WHERE is_demo = 1').run();
  db.prepare('DELETE FROM scans WHERE is_demo = 1').run();
}

export function getRecentUserActivityFromDb(userId, limit = 10) {
  if (!userId) return [];
  const rows = db
    .prepare(`
      SELECT id, submitted_domain, normalized_url, risk_score, risk_level, created_at
      FROM scans
      WHERE user_id = ?
      ORDER BY created_at DESC
      LIMIT ?
    `)
    .all(userId, limit);
  return rows.map((r) => ({
    type: 'scan',
    scanId: r.id,
    domain: r.submitted_domain,
    url: r.normalized_url,
    riskScore: r.risk_score,
    riskLevel: r.risk_level,
    timestamp: r.created_at,
  }));
}

export function getFrequentIndicators(userId, limit = 8) {
  if (!userId) return [];
  return db
    .prepare(`
      SELECT indicator_id as id, name, COUNT(*) as count
      FROM scan_indicators
      WHERE user_id = ? AND detected = 1
      GROUP BY indicator_id, name
      ORDER BY count DESC, name ASC
      LIMIT ?
    `)
    .all(userId, limit);
}

export default db;
