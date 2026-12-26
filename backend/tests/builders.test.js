import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { validateSubmittedUrl, isPrivateOrReservedIP } from '../src/security/ssrf.js';
import { parseDomainHierarchy } from '../src/services/dns.service.js';
import { evaluateExplainableIndicators } from '../src/services/explainableDetector.service.js';
import { buildDomainTimeline } from '../src/services/timeline.service.js';
import { saveScanRecord, saveObservationRecord, countScans } from '../src/db/database.js';
import { createUser, createSession } from '../src/db/user.repository.js';
import { hashSessionToken } from '../src/middleware/auth.middleware.js';

function scoreUrlOffline(rawUrl) {
  const check = validateSubmittedUrl(rawUrl);
  assert.equal(check.valid, true, `Expected valid URL for ${rawUrl}, got error: ${check.error}`);
  const hierarchy = parseDomainHierarchy(check.hostname);
  const dnsResult = {
    ...hierarchy,
    aRecords: [],
    aaaaRecords: [],
    blockedPrivateIps: [],
    dnsRebindingBlocked: false,
    lookupStatus: check.isPrivateOrInternalHost ? 'skipped_ssrf' : 'offline',
  };
  return {
    check,
    result: evaluateExplainableIndicators({
      parsedUrl: check.parsed,
      dnsResult,
      threatIntel: { providers: [] },
    }),
  };
}

test('TC-01: empty field rejected with clear message', () => {
  const res = validateSubmittedUrl('');
  assert.equal(res.valid, false);
  assert.match(res.error, /required/i);
});

test('TC-02: malformed text rejected (including bare word without dot)', () => {
  assert.equal(validateSubmittedUrl('not a valid url').valid, false);
  assert.equal(validateSubmittedUrl('justtext').valid, false);
  assert.equal(validateSubmittedUrl('javascript:alert(1)').valid, false);
});

test('TC-03: https://www.example.com/sample/page-0 scores Safe (0-19)', () => {
  const { result } = scoreUrlOffline('https://www.example.com/sample/page-0');
  assert.equal(result.riskLevel, 'safe');
  assert.ok(result.riskScore <= 19);
});

test('TC-04: http://paypal-account-verify.test/login flags brand, HTTP and keywords', () => {
  const { result } = scoreUrlOffline('http://paypal-account-verify.test/login');
  const brand = result.indicators.find((i) => i.id === 'brand_impersonation');
  const http = result.indicators.find((i) => i.id === 'http_protocol');
  const kw = result.indicators.find((i) => i.id === 'suspicious_url_structure');
  assert.equal(brand?.detected, true);
  assert.equal(http?.detected, true);
  assert.equal(kw?.detected, true);
});

test('TC-05: http://192.0.2.45/verify/account.php returns score >= 60 with network skipped', () => {
  const { check, result } = scoreUrlOffline('http://192.0.2.45/verify/account.php');
  assert.equal(check.isPrivateOrInternalHost, true);
  assert.ok(result.riskScore >= 60);
  const dns = result.indicators.find((i) => i.id === 'dns_resolution_anomaly');
  assert.equal(dns?.status, 'not checked');
  assert.equal(dns?.confidence, 'Not applicable');
});

test('TC-06: https://example.test/redirect?url=http://127.0.0.1:8080/fake detects embedded target >= 40', () => {
  const { result } = scoreUrlOffline('https://example.test/redirect?url=http://127.0.0.1:8080/fake');
  const emb = result.indicators.find((i) => i.id === 'embedded_query_target');
  assert.equal(emb?.detected, true);
  assert.ok(result.riskScore >= 40);
});

test('TC-07: punycode host on .test triggers punycode indicator', () => {
  const { result } = scoreUrlOffline('https://xn--pypal-4ve.test/login');
  const puny = result.indicators.find((i) => i.id === 'punycode_idn');
  assert.equal(puny?.detected, true);
});

test('TC-08: private and loopback addresses blocked from network connections', () => {
  for (const addr of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '[::1]', '2130706433', '0177.0.0.1', '127.1', '::ffff:7f00:1']) {
    assert.equal(isPrivateOrReservedIP(addr), true, `Expected ${addr} to be blocked`);
  }
});

test('TC-09 & defect regression: unchecked threat intel and DNS are labelled "not checked", never "clean" or "high"', () => {
  const { result } = scoreUrlOffline('https://www.example.test/sample/page-0');
  const ipRep = result.indicators.find((i) => i.id === 'malicious_ip_reputation');
  const domRep = result.indicators.find((i) => i.id === 'malicious_domain_reputation');
  const dns = result.indicators.find((i) => i.id === 'dns_resolution_anomaly');
  assert.equal(ipRep?.status, 'not checked');
  assert.equal(domRep?.status, 'not checked');
  assert.equal(dns?.status, 'not checked');
  assert.equal(ipRep?.confidence, 'Not applicable');
  assert.equal(domRep?.confidence, 'Not applicable');
  assert.equal(dns?.confidence, 'Not applicable');
  assert.equal(dns?.dataAvailability, 'not checked');
});

test('Phase 2.2: brand + credential/HTTP combo bonus is explained and capped at 100', () => {
  const { result } = scoreUrlOffline('http://paypal-account-verify.test/login?urgent=1');
  const combo = result.indicators.find((i) => i.id === 'brand_combo_bonus');
  assert.equal(combo?.detected, true);
  assert.equal(combo?.riskContribution, 15);
  assert.ok(result.riskScore <= 100);
});

test('Phase 2.4: benign look-alike URLs stay Safe', () => {
  for (const url of [
    'https://www.example.com/sample/page-0',
    'https://docs.example.org/help',
    'https://accounts.google.com/signin',
  ]) {
    const { result } = scoreUrlOffline(url);
    assert.equal(result.riskLevel, 'safe', `Expected Safe for ${url}, got ${result.riskScore}/${result.riskLevel}`);
  }
});

test('TC-11: same domain scanned twice creates two records and reports no false change', () => {
  const user = createUser({
    email: `tc11-${crypto.randomUUID().slice(0, 6)}@example.test`,
    name: 'TC11 User',
    provider: 'google',
    providerId: `g-${crypto.randomUUID()}`,
  });
  const domain = `tc11-${crypto.randomUUID().slice(0, 6)}.test`;
  for (let i = 0; i < 2; i++) {
    const scanId = `tc11-${i}-${crypto.randomUUID().slice(0, 6)}`;
    const ts = new Date(Date.now() + i * 1000).toISOString();
    saveScanRecord({
      id: scanId,
      userId: user.id,
      url: `https://${domain}/`,
      normalizedUrl: `https://${domain}/`,
      submittedDomain: domain,
      rootDomain: domain,
      subdomains: [],
      protocol: 'https',
      riskScore: 0,
      riskLevel: 'safe',
      isDemo: false,
      dns: { aRecords: [], aaaaRecords: [] },
      ipIntel: [],
      indicators: { indicators: [] },
      threatIntel: { providers: [] },
      relationshipGraph: { nodes: [], edges: [] },
      redirectInfo: { checked: false },
      createdAt: ts,
    });
    saveObservationRecord({
      id: crypto.randomUUID(),
      scanId,
      userId: user.id,
      domain,
      aRecords: [],
      aaaaRecords: [],
      ips: [],
      asn: null,
      hostingProvider: null,
      domainReputation: 'not checked',
      ipReputation: 'not checked',
      threatIntelSummary: 'Not checked',
      riskScore: 0,
      isDemo: false,
      observedAt: ts,
    });
  }
  const tl = buildDomainTimeline(domain, user.id);
  assert.equal(tl.totalObservations, 2);
  assert.equal(tl.changesSummary.length, 0);
});

test('TC-12, TC-13, TC-14, TC-16: API integration (dashboard delta, XSS/SQLi plain text, rate limit, cross-user 404)', async () => {
  const userA = createUser({ email: `api-a-${crypto.randomUUID().slice(0, 6)}@example.test`, name: 'API A', provider: 'google', providerId: `g-${crypto.randomUUID()}` });
  const userB = createUser({ email: `api-b-${crypto.randomUUID().slice(0, 6)}@example.test`, name: 'API B', provider: 'github', providerId: `gh-${crypto.randomUUID()}` });
  const tokA = crypto.randomBytes(20).toString('hex');
  const tokB = crypto.randomBytes(20).toString('hex');
  createSession({ userId: userA.id, tokenHash: hashSessionToken(tokA), expiresAt: new Date(Date.now() + 3600000).toISOString() });
  createSession({ userId: userB.id, tokenHash: hashSessionToken(tokB), expiresAt: new Date(Date.now() + 3600000).toISOString() });

  const port = 3097;
  const dbPath = process.env.DB_PATH || path.resolve('data', 'phishguard.db');
  const child = spawn(process.execPath, ['src/index.js'], {
    cwd: process.cwd(),
    env: { ...process.env, PORT: String(port), DB_PATH: dbPath, FRONTEND_URL: 'http://localhost:4173', REDIS_NAMESPACE: 'phishguard_tc' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Server start timeout')), 5000);
      child.stdout.on('data', (d) => { if (String(d).includes('listening')) { clearTimeout(t); resolve(); } });
    });

    const base = `http://localhost:${port}`;
    const cA = `pg_session=${tokA}`;
    const cB = `pg_session=${tokB}`;

    // TC-02 via API: nothing saved
    const beforeCount = countScans({ userId: userA.id });
    const badRes = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cA },
      body: JSON.stringify({ url: 'justtext' }),
    });
    assert.equal(badRes.status, 400);
    assert.equal(countScans({ userId: userA.id }), beforeCount);

    // TC-12: dashboard totals rise by 1 after scan
    const d0 = await fetch(`${base}/api/dashboard`, { headers: { Cookie: cA } }).then((r) => r.json());
    const scanRes = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cA },
      body: JSON.stringify({ url: 'http://192.0.2.45/verify/account.php' }),
    });
    assert.equal(scanRes.status, 201);
    const createdScan = await scanRes.json();
    const d1 = await fetch(`${base}/api/dashboard`, { headers: { Cookie: cA } }).then((r) => r.json());
    assert.equal(d1.stats.totalScans, d0.stats.totalScans + 1);

    // TC-16: another user's scan ID refused (404)
    const cross = await fetch(`${base}/api/scans/${createdScan.id}`, { headers: { Cookie: cB } });
    assert.equal(cross.status, 404);

    // TC-13: SQL and script text handled safely
    const xssRes = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cA },
      body: JSON.stringify({ url: "http://192.0.2.45/<script>alert(1)</script>?q=' OR '1'='1" }),
    });
    assert.equal(xssRes.status, 201);

    // TC-14: rapid requests trigger rate limiter (429 after 30 req/min)
    let got429 = false;
    for (let i = 0; i < 32; i++) {
      const r = await fetch(`${base}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cA },
        body: JSON.stringify({ url: 'http://192.0.2.45/verify/account.php' }),
      });
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    assert.equal(got429, true, 'Expected HTTP 429 rate limit on rapid requests');
  } finally {
    child.kill();
  }
});
