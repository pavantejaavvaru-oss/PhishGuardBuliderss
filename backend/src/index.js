import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import {
  listScans,
  countScans,
  getDashboardAggregations,
  getScanById,
  listObservedDomains,
  getPublicSettings,
  setSetting,
  getFrequentIndicators,
} from './db/database.js';
import { runSecurityScan } from './services/scan.service.js';
import { buildDomainTimeline } from './services/timeline.service.js';
import { getUserRecentActivity, isRedisConnected } from './services/cache.service.js';
import { isReferenceDbAvailable } from './db/reference.db.js';
import { requireAuth } from './middleware/auth.middleware.js';
import authRoutes from './routes/auth.routes.js';
import referenceRoutes from './routes/reference.routes.js';

const app = express();
app.set('trust proxy', 1);
const PORT = Number(process.env.PORT) || 3001;
const FRONTEND_URL = process.env.FRONTEND_URL || 'http://localhost:4173';

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
      },
    },
  })
);
app.use(
  cors({
    origin: FRONTEND_URL,
    credentials: true,
  })
);
app.use(cookieParser());
app.use(express.json({ limit: '256kb' }));

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Rate limit exceeded. Please wait before submitting more scans.' },
});

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'PhishGuard API',
    redisConnected: isRedisConnected(),
    referenceDbAvailable: isReferenceDbAvailable(),
    timestamp: new Date().toISOString(),
  });
});

app.use('/api/auth', authRoutes);
app.use('/api/reference', referenceRoutes);

const sseClients = new Map();

function emitUserEvent(userId, eventName, payload) {
  const clients = sseClients.get(userId);
  if (!clients || clients.size === 0) return;
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of clients) {
    res.write(data);
  }
}

app.get('/api/events', requireAuth, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const userId = req.user.id;
  if (!sseClients.has(userId)) sseClients.set(userId, new Set());
  sseClients.get(userId).add(res);
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);

  const keepAlive = setInterval(() => {
    res.write(': keepalive\n\n');
  }, 25000);

  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.get(userId)?.delete(res);
  });
});

app.post('/api/scan', requireAuth, scanLimiter, async (req, res) => {
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
    const { url, checkRedirects = false } = req.body;
    if (typeof url !== 'string' || !url.trim()) {
      return res.status(400).json({ error: 'URL is required and must be a string.' });
    }
    if (typeof checkRedirects !== 'boolean') {
      return res.status(400).json({ error: 'checkRedirects must be a boolean.' });
    }
    const result = await runSecurityScan(url, {
      checkRedirects,
      userId: req.user.id,
    });
    emitUserEvent(req.user.id, 'scan_completed', {
      scanId: result.id,
      riskScore: result.riskScore,
      riskLevel: result.riskLevel,
      submittedDomain: result.submittedDomain,
    });
    res.status(201).json(result);
  } catch (err) {
    const status = err.statusCode || 500;
    const message = status >= 500 ? 'Scan failed.' : err.message || 'Scan failed.';
    res.status(status).json({ error: message });
  }
});

app.get('/api/scans', requireAuth, (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
  const page = Math.max(1, Number(req.query.page) || 1);
  const offset = req.query.offset !== undefined
    ? Math.max(0, Number(req.query.offset) || 0)
    : (page - 1) * limit;
  const scans = listScans({ limit, offset, userId: req.user.id });
  const total = countScans({ userId: req.user.id });
  res.json({ scans, total, page, limit, offset, totalPages: Math.ceil(total / limit) });
});

app.get('/api/scans/:id', requireAuth, (req, res) => {
  const scan = getScanById(req.params.id, req.user.id);
  if (!scan) {
    return res.status(404).json({ error: 'Scan not found.' });
  }
  const timeline = buildDomainTimeline(scan.submittedDomain, req.user.id);
  res.json({ ...scan, timeline });
});

app.get('/api/activity', requireAuth, async (req, res) => {
  const activity = await getUserRecentActivity(req.user.id);
  res.json({ activity, redisConnected: isRedisConnected() });
});

app.get('/api/dashboard', requireAuth, async (req, res) => {
  const agg = getDashboardAggregations(req.user.id);
  const recentScans = listScans({ limit: 50, userId: req.user.id });

  // Aggregate unique IPs and ASNs from recent scan records (bounded for performance)
  const ipMap = new Map();
  const asnMap = new Map();
  let feedsAvailableScans = 0;

  for (const scan of recentScans) {
    if (scan.threatIntel?.availableCount > 0) {
      feedsAvailableScans += 1;
    }
    for (const ip of scan.ipIntel || []) {
      if (!ip.ip) continue;
      if (!ipMap.has(ip.ip)) {
        ipMap.set(ip.ip, {
          ip: ip.ip,
          version: ip.version,
          asn: ip.asn,
          hostingProvider: ip.hostingProvider,
          isp: ip.isp,
          country: ip.country,
          countryCode: ip.countryCode,
          city: ip.city,
          dataAvailable: ip.dataAvailable,
          seenInScans: 1,
          lastSeen: scan.createdAt,
          domains: [scan.submittedDomain],
        });
      } else {
        const entry = ipMap.get(ip.ip);
        entry.seenInScans += 1;
        if (!entry.domains.includes(scan.submittedDomain)) {
          entry.domains.push(scan.submittedDomain);
        }
      }
      if (ip.asn) {
        asnMap.set(ip.asn, (asnMap.get(ip.asn) || 0) + 1);
      }
    }
  }

  const latestScan = recentScans[0] || null;
  const observedDomains = listObservedDomains(req.user.id);
  const recentTimelines = observedDomains.slice(0, 5).map((d) => buildDomainTimeline(d.domain, req.user.id));
  const recentActivity = await getUserRecentActivity(req.user.id);
  const frequentIndicators = getFrequentIndicators(req.user.id, 8);

  res.json({
    stats: {
      totalScans: agg.totalScans,
      scansToday: agg.scansToday,
      safeCount: agg.bands.safe,
      lowCount: agg.bands.low,
      mediumCount: agg.bands.medium,
      highCount: agg.bands.high,
      criticalCount: agg.bands.critical,
      uniqueIps: ipMap.size,
      uniqueAsns: asnMap.size,
      feedsAvailableScans,
    },
    riskDistribution: [
      { level: 'safe', label: 'Safe', count: agg.bands.safe },
      { level: 'low', label: 'Low', count: agg.bands.low },
      { level: 'medium', label: 'Medium', count: agg.bands.medium },
      { level: 'high', label: 'High', count: agg.bands.high },
      { level: 'critical', label: 'Critical', count: agg.bands.critical },
    ],
    sevenDayTrend: agg.sevenDayTrend,
    frequentIndicators,
    ipOverview: Array.from(ipMap.values()).slice(0, 20),
    recentScans: recentScans.slice(0, 10),
    recentActivity,
    featuredGraph: latestScan ? latestScan.relationshipGraph : { nodes: [], edges: [] },
    featuredGraphDomain: latestScan ? latestScan.submittedDomain : null,
    recentTimelines,
    observedDomains,
  });
});

app.get('/api/ip-intel', requireAuth, (req, res) => {
  const includeDemo = req.query.includeDemo !== 'false';
  const scans = listScans({ limit: 500, includeDemo, userId: req.user.id });
  const ipMap = new Map();

  for (const scan of scans) {
    for (const ip of scan.ipIntel || []) {
      if (!ip.ip) continue;
      if (!ipMap.has(ip.ip)) {
        ipMap.set(ip.ip, {
          ...ip,
          domains: [scan.submittedDomain],
          scanIds: [scan.id],
          maxRiskScore: scan.riskScore,
          lastSeen: scan.createdAt,
          isDemo: scan.isDemo,
        });
      } else {
        const existing = ipMap.get(ip.ip);
        if (!existing.domains.includes(scan.submittedDomain)) {
          existing.domains.push(scan.submittedDomain);
        }
        existing.scanIds.push(scan.id);
        existing.maxRiskScore = Math.max(existing.maxRiskScore, scan.riskScore);
      }
    }
  }

  res.json({ ips: Array.from(ipMap.values()) });
});

app.get('/api/timeline', requireAuth, (req, res) => {
  const domains = listObservedDomains(req.user.id);
  const timelines = domains.map((d) => buildDomainTimeline(d.domain, req.user.id));
  res.json({ domains, timelines });
});

app.get('/api/timeline/:domain', requireAuth, (req, res) => {
  const timeline = buildDomainTimeline(req.params.domain, req.user.id);
  res.json(timeline);
});

app.get('/api/settings', requireAuth, (_req, res) => {
  res.json({ settings: getPublicSettings() });
});

app.put('/api/settings', requireAuth, (req, res) => {
  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return res.status(400).json({ error: 'Request body must be a JSON object.' });
  }
  const allowedKeys = [
    'virustotal_api_key',
    'abuseipdb_api_key',
    'safe_browsing_api_key',
    'ipinfo_token',
    'dns_timeout_ms',
    'api_timeout_ms',
  ];

  for (const key of ['dns_timeout_ms', 'api_timeout_ms']) {
    if (Object.prototype.hasOwnProperty.call(body, key) && body[key] !== undefined && body[key] !== '') {
      const num = Number(body[key]);
      if (!Number.isFinite(num) || num < 500 || num > 30000) {
        return res.status(400).json({ error: `${key} must be a number between 500 and 30000.` });
      }
      body[key] = String(Math.round(num));
    }
  }

  for (const key of allowedKeys) {
    if (Object.prototype.hasOwnProperty.call(body, key) && body[key] !== undefined) {
      if (typeof body[key] !== 'string' && typeof body[key] !== 'number') {
        return res.status(400).json({ error: `${key} must be a string.` });
      }
      setSetting(key, body[key]);
    }
  }

  res.json({ settings: getPublicSettings(), saved: true });
});

app.use('/api/*', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// Never leak stack traces or HTML error pages from API
app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON in request body.' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload too large.' });
  }
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`PhishGuard API listening on http://localhost:${PORT}`);
});
