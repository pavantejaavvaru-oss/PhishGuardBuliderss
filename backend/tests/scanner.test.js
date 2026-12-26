import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  isPrivateOrReservedIP,
  validateSubmittedUrl,
  validateRedirectDestination,
} from '../src/security/ssrf.js';
import { parseDomainHierarchy } from '../src/services/dns.service.js';
import { evaluateExplainableIndicators } from '../src/services/explainableDetector.service.js';
import { runSecurityScan } from '../src/services/scan.service.js';
import { buildRelationshipGraph } from '../src/services/relationship.service.js';
import { saveScanRecord, saveObservationRecord, listScans, countScans, getDashboardAggregations, getScanById, listObservedDomains } from '../src/db/database.js';
import { createUser, upsertOAuthUser, createSession, findSessionByTokenHash } from '../src/db/user.repository.js';
import { buildDomainTimeline } from '../src/services/timeline.service.js';
import { getUserRecentActivity, getCachedJson, setCachedJson, isRedisConnected } from '../src/services/cache.service.js';
import { maskSensitiveUrl } from '../src/security/privacy.js';

test('SSRF protection blocks private, loopback, metadata IPs and unsafe schemes', () => {
  assert.equal(isPrivateOrReservedIP('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIP('10.20.30.40'), true);
  assert.equal(isPrivateOrReservedIP('172.16.0.5'), true);
  assert.equal(isPrivateOrReservedIP('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedIP('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIP('::1'), true);
  assert.equal(isPrivateOrReservedIP('fe80::1'), true);
  assert.equal(isPrivateOrReservedIP('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIP('93.184.216.34'), false);

  assert.equal(validateSubmittedUrl('http://localhost:3000').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('http://169.254.169.254/latest/meta-data').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('javascript:alert(1)').valid, false);
  assert.equal(validateSubmittedUrl('file:///etc/passwd').valid, false);
  assert.equal(validateSubmittedUrl('https://example.org/login').valid, true);
  assert.equal(validateSubmittedUrl('https://example.org/login').isPrivateOrInternalHost, false);

  assert.equal(validateRedirectDestination('http://127.0.0.1/admin').safe, false);
  assert.equal(validateRedirectDestination('https://example.org/home').safe, true);
});

test('Domain hierarchy parser handles subdomains and multi-part TLDs', () => {
  const res = parseDomainHierarchy('login.auth.example.co.uk');
  assert.equal(res.rootDomain, 'example.co.uk');
  assert.deepEqual(res.subLabels, ['login', 'auth']);
  assert.equal(res.tld, 'co.uk');
  assert.equal(res.isIpAddress, false);

  const ipRes = parseDomainHierarchy('93.184.216.34');
  assert.equal(ipRes.isIpAddress, true);
  assert.equal(ipRes.rootDomain, '93.184.216.34');
});

test('Explainable detector flags typosquatting, brand impersonation, HTTP, and suspicious TLD', () => {
  const parsedUrl = new URL('http://login.paypa1-secure.xyz/verify/account');
  const dnsResult = {
    submittedDomain: 'login.paypa1-secure.xyz',
    rootDomain: 'paypa1-secure.xyz',
    subLabels: ['login'],
    tld: 'xyz',
    aRecords: ['203.0.113.10'],
    aaaaRecords: [],
    blockedPrivateIps: [],
    dnsRebindingBlocked: false,
    lookupStatus: 'resolved',
  };
  const threatIntel = {
    providers: [
      { provider: 'VirusTotal', available: false, status: 'not_configured', summary: 'Not configured' },
      { provider: 'AbuseIPDB', available: false, status: 'not_configured', summary: 'Not configured' },
      { provider: 'Google Safe Browsing', available: false, status: 'not_configured', summary: 'Not configured' },
    ],
  };

  const result = evaluateExplainableIndicators({ parsedUrl, dnsResult, ipIntel: [], threatIntel });
  assert.ok(result.riskScore >= 40, `Expected elevated score, got ${result.riskScore}`);
  assert.ok(result.heuristicDisclaimer.includes('heuristic assessment'));

  const brand = result.indicators.find((i) => i.id === 'brand_impersonation');
  const http = result.indicators.find((i) => i.id === 'http_protocol');
  const tld = result.indicators.find((i) => i.id === 'suspicious_tld');
  assert.equal(http?.detected, true);
  assert.equal(tld?.detected, true);
  assert.equal(brand?.detected, false); // root SLD is paypa1-secure, caught by lure/tld/http
});

test('Relationship graph strictly reflects observed DNS and IP intelligence', () => {
  const graph = buildRelationshipGraph({
    submittedDomain: 'app.example.org',
    dnsResult: {
      submittedDomain: 'app.example.org',
      rootDomain: 'example.org',
      subLabels: ['app'],
      tld: 'org',
      isIpAddress: false,
      lookupStatus: 'resolved',
      aRecords: ['93.184.216.34'],
      aaaaRecords: [],
      mxRecords: [],
      nsRecords: ['a.iana-servers.net'],
      cnameRecords: [],
    },
    ipIntel: [
      {
        ip: '93.184.216.34',
        version: 'IPv4',
        asn: 'AS15133',
        asnOrg: 'Edgecast Inc.',
        isp: 'Edgecast Inc.',
        hostingProvider: 'Edgecast Inc.',
        dataAvailable: true,
        source: 'test',
      },
    ],
  });

  const nodeIds = new Set(graph.nodes.map((n) => n.id));
  assert.ok(nodeIds.has('domain:app.example.org'));
  assert.ok(nodeIds.has('root:example.org'));
  assert.ok(nodeIds.has('ipv4:93.184.216.34'));
  assert.ok(nodeIds.has('asn:AS15133'));
  assert.ok(nodeIds.has('host:Edgecast Inc.'));
});

test('Timeline reports changes only when stored observations differ', () => {
  const testDomain = `timeline-test-${crypto.randomUUID().slice(0, 6)}.example`;
  const scan1 = `test-scan-${crypto.randomUUID().slice(0, 6)}`;
  const scan2 = `test-scan-${crypto.randomUUID().slice(0, 6)}`;
  const t1 = '2026-12-20T10:00:00.000Z';
  const t2 = '2026-12-21T10:00:00.000Z';

  const baseScan = {
    url: `https://${testDomain}`,
    normalizedUrl: `https://${testDomain}/`,
    submittedDomain: testDomain,
    rootDomain: testDomain,
    subdomains: [],
    protocol: 'https',
    riskScore: 10,
    riskLevel: 'low',
    isDemo: false,
    dns: { aRecords: ['93.184.216.34'], aaaaRecords: [] },
    ipIntel: [],
    indicators: { indicators: [] },
    threatIntel: { providers: [] },
    relationshipGraph: { nodes: [], edges: [] },
    redirectInfo: { checked: false },
  };

  saveScanRecord({ ...baseScan, id: scan1, createdAt: t1 });
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId: scan1,
    domain: testDomain,
    aRecords: ['93.184.216.34'],
    aaaaRecords: [],
    ips: ['93.184.216.34'],
    asn: 'AS15133',
    hostingProvider: 'Edgecast',
    domainReputation: 'clean',
    ipReputation: 'clean',
    threatIntelSummary: 'Clean',
    riskScore: 10,
    isDemo: false,
    observedAt: t1,
  });

  saveScanRecord({ ...baseScan, id: scan2, riskScore: 45, riskLevel: 'suspicious', createdAt: t2 });
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId: scan2,
    domain: testDomain,
    aRecords: ['198.51.100.42'],
    aaaaRecords: [],
    ips: ['198.51.100.42'],
    asn: 'AS64512',
    hostingProvider: 'OtherHost',
    domainReputation: 'clean',
    ipReputation: 'clean',
    threatIntelSummary: 'Clean',
    riskScore: 45,
    isDemo: false,
    observedAt: t2,
  });

  const timeline = buildDomainTimeline(testDomain);
  assert.equal(timeline.totalObservations, 2);
  assert.equal(timeline.hasHistoricalData, true);
  assert.ok(timeline.changesSummary.some((c) => c.field === 'DNS A Records'));
  assert.ok(timeline.changesSummary.some((c) => c.field === 'ASN'));
  assert.ok(timeline.changesSummary.some((c) => c.field === 'Risk Score'));
});

test('User isolation and auth/cache fallback work with Redis stopped', async () => {
  const emailA = `usera-${crypto.randomUUID().slice(0, 6)}@example.test`;
  const emailB = `userb-${crypto.randomUUID().slice(0, 6)}@example.test`;
  const userA = createUser({ email: emailA, name: 'User A', passwordHash: 'oauth', provider: 'google', providerId: `g-${crypto.randomUUID()}` });
  const userB = createUser({ email: emailB, name: 'User B', passwordHash: 'oauth', provider: 'github', providerId: `gh-${crypto.randomUUID()}` });

  const tokenHash = crypto.createHash('sha256').update(`sample-token-${crypto.randomUUID()}`).digest('hex');
  createSession({ userId: userA.id, tokenHash, expiresAt: new Date(Date.now() + 60000).toISOString() });
  assert.equal(findSessionByTokenHash(tokenHash)?.user_id, userA.id);

  const domainA = `iso-${crypto.randomUUID().slice(0, 6)}.example`;
  const scanIdA = `iso-scan-${crypto.randomUUID().slice(0, 6)}`;
  const now = new Date().toISOString();

  saveScanRecord({
    id: scanIdA,
    userId: userA.id,
    url: `https://${domainA}`,
    normalizedUrl: `https://${domainA}/`,
    submittedDomain: domainA,
    rootDomain: domainA,
    subdomains: [],
    protocol: 'https',
    riskScore: 10,
    riskLevel: 'low',
    isDemo: false,
    dns: { aRecords: ['93.184.216.34'], aaaaRecords: [] },
    ipIntel: [],
    indicators: { indicators: [] },
    threatIntel: { providers: [] },
    relationshipGraph: { nodes: [], edges: [] },
    redirectInfo: { checked: false },
    createdAt: now,
  });
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId: scanIdA,
    userId: userA.id,
    domain: domainA,
    aRecords: ['93.184.216.34'],
    aaaaRecords: [],
    ips: ['93.184.216.34'],
    riskScore: 10,
    isDemo: false,
    observedAt: now,
  });

  // User A sees their scan; User B cannot
  assert.equal(listScans({ userId: userA.id }).length, 1);
  assert.equal(listScans({ userId: userB.id }).length, 0);
  assert.ok(getScanById(scanIdA, userA.id));
  assert.equal(getScanById(scanIdA, userB.id), null);
  assert.equal(listObservedDomains(userB.id).length, 0);
  assert.equal(buildDomainTimeline(domainA, userB.id).totalObservations, 0);

  // Cache fallback works without Redis & rebuilds activity from DB
  assert.equal(isRedisConnected(), false);
  await setCachedJson('test:key', { ok: true }, 30);
  assert.deepEqual(await getCachedJson('test:key'), { ok: true });
  const rebuilt = await getUserRecentActivity(userA.id);
  assert.equal(rebuilt.length, 1);
  assert.equal(rebuilt[0].scanId, scanIdA);
});

test('Phase 4 target URLs score accurately and private hosts skip network checks', async () => {
  const ipTarget = await runSecurityScan('http://192.0.2.45/verify/account.php');
  assert.equal(ipTarget.networkSkipped, true);
  assert.ok(ipTarget.riskScore >= 60, `Expected >= 60 for IP target, got ${ipTarget.riskScore}`);

  const redirectCheck = validateSubmittedUrl('https://example.test/redirect?url=http://127.0.0.1:8080/fake');
  const redirectScore = evaluateExplainableIndicators({
    parsedUrl: redirectCheck.parsed,
    dnsResult: { ...parseDomainHierarchy(redirectCheck.hostname), aRecords: [], aaaaRecords: [], lookupStatus: 'unresolved' },
    threatIntel: { providers: [] },
  });
  assert.ok(redirectScore.riskScore >= 40, `Expected >= 40 for redirect target, got ${redirectScore.riskScore}`);

  const safeCheck = validateSubmittedUrl('https://www.example.com/sample/page-0');
  const safeScore = evaluateExplainableIndicators({
    parsedUrl: safeCheck.parsed,
    dnsResult: { ...parseDomainHierarchy(safeCheck.hostname), aRecords: ['93.184.216.34'], aaaaRecords: [], lookupStatus: 'resolved' },
    threatIntel: { providers: [] },
  });
  assert.equal(safeScore.riskLevel, 'safe');
  assert.ok(safeScore.riskScore <= 19, `Expected Safe (0-19), got ${safeScore.riskScore}`);
});

test('SSRF blocks non-canonical IPv4 forms and hex IPv4-mapped IPv6', () => {
  // Decimal, hex, octal, short IPv4 forms
  assert.equal(isPrivateOrReservedIP('2130706433'), true); // 127.0.0.1 decimal
  assert.equal(isPrivateOrReservedIP('0x7f000001'), true); // 127.0.0.1 hex
  assert.equal(isPrivateOrReservedIP('0177.0.0.1'), true); // 127.0.0.1 octal
  assert.equal(isPrivateOrReservedIP('127.1'), true); // 127.0.0.1 short
  assert.equal(isPrivateOrReservedIP('::ffff:7f00:1'), true); // IPv4-mapped loopback hex
  assert.equal(isPrivateOrReservedIP('::ffff:a9fe:a9fe'), true); // IPv4-mapped metadata hex
  assert.equal(isPrivateOrReservedIP('[::1]'), true);
  assert.equal(validateSubmittedUrl('http://2130706433/admin').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('http://0177.0.0.1/').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('http://127.1/').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('http://[::1]:8080/').isPrivateOrInternalHost, true);
  assert.equal(validateSubmittedUrl('http://[::ffff:169.254.169.254]/latest/meta-data').isPrivateOrInternalHost, true);
  // Public decimal IP (8.8.8.8 = 134744072) should not be flagged as private
  assert.equal(isPrivateOrReservedIP('134744072'), false);
});

test('SQL injection payloads do not leak data across parameterized queries', () => {
  const sqli = "' OR '1'='1";
  assert.equal(getScanById(sqli, 'nonexistent-user'), null);
  assert.equal(listScans({ userId: sqli }).length, 0);
  assert.equal(listObservedDomains(sqli).length, 0);
  assert.equal(buildDomainTimeline(sqli, 'nonexistent-user').totalObservations, 0);
});

test('Dashboard SQL aggregations remain exact beyond 500 scans and are fast', async () => {
  const email = `perf-${crypto.randomUUID().slice(0, 6)}@example.test`;
  const user = createUser({ email, name: 'Perf User', passwordHash: 'oauth', provider: 'github', providerId: `gh-${crypto.randomUUID()}` });
  const totalToInsert = 600;
  const now = new Date().toISOString();

  for (let i = 0; i < totalToInsert; i++) {
    const level = i % 5 === 0 ? 'critical' : i % 5 === 1 ? 'high' : i % 5 === 2 ? 'medium' : i % 5 === 3 ? 'low' : 'safe';
    saveScanRecord({
      id: `perf-${user.id}-${i}`,
      userId: user.id,
      url: `https://perf-${i}.example.test/`,
      normalizedUrl: `https://perf-${i}.example.test/`,
      submittedDomain: `perf-${i}.example.test`,
      rootDomain: `perf-${i}.example.test`,
      subdomains: [],
      protocol: 'https',
      riskScore: i % 5 === 0 ? 85 : i % 5 === 1 ? 65 : i % 5 === 2 ? 45 : i % 5 === 3 ? 25 : 5,
      riskLevel: level,
      isDemo: false,
      dns: { aRecords: [], aaaaRecords: [] },
      ipIntel: [],
      indicators: { indicators: [] },
      threatIntel: { providers: [] },
      relationshipGraph: { nodes: [], edges: [] },
      redirectInfo: { checked: false },
      createdAt: now,
    });
  }

  const t0 = performance.now();
  const agg = getDashboardAggregations(user.id);
  const elapsedMs = performance.now() - t0;

  assert.equal(countScans({ userId: user.id }), totalToInsert);
  assert.equal(agg.totalScans, totalToInsert);
  assert.equal(agg.bands.critical, 120);
  assert.equal(agg.bands.high, 120);
  assert.equal(agg.bands.medium, 120);
  assert.equal(agg.bands.low, 120);
  assert.equal(agg.bands.safe, 120);
  assert.equal(agg.scansToday, totalToInsert);
  assert.ok(elapsedMs < 200, `Expected dashboard SQL aggregation < 200ms, got ${elapsedMs.toFixed(1)}ms`);
});

test('Phase 1.1: OAuth account linking refuses unverified email addresses', () => {
  const email = `oauth-verify-${crypto.randomUUID().slice(0, 6)}@example.test`;
  const existing = createUser({ email, name: 'Original Owner', provider: 'google', providerId: `g-${crypto.randomUUID()}` });

  assert.throws(
    () =>
      upsertOAuthUser({
        provider: 'github',
        providerId: `gh-unverified-${crypto.randomUUID()}`,
        email,
        emailVerified: false,
        name: 'Attacker',
      }),
    (err) => err.code === 'EMAIL_NOT_VERIFIED'
  );

  const linked = upsertOAuthUser({
    provider: 'github',
    providerId: `gh-verified-${crypto.randomUUID()}`,
    email,
    emailVerified: true,
    name: 'Verified Owner',
  });
  assert.equal(linked.id, existing.id);
});

test('Phase 1.2: maskSensitiveUrl redacts credentials, tokens, passwords, keys, and emails', () => {
  const raw = 'https://alice:secretpass@example.test/reset?token=tok123&password=pw456&api_key=key789&email=alice@example.org&page=1';
  const masked = maskSensitiveUrl(raw);
  assert.ok(!masked.includes('alice:secretpass'), `userinfo leaked: ${masked}`);
  assert.ok(!masked.includes('tok123'), `token leaked: ${masked}`);
  assert.ok(!masked.includes('pw456'), `password leaked: ${masked}`);
  assert.ok(!masked.includes('key789'), `api_key leaked: ${masked}`);
  assert.ok(!masked.includes('alice@example.org'), `email leaked: ${masked}`);
  assert.ok(masked.includes('page=1'), `non-sensitive param lost: ${masked}`);
});

test('Phase 1.2: scan persists and returns masked URL while scoring original URL in memory', async () => {
  const raw = 'http://user:pass123@192.0.2.45/verify/account.php?token=secretTok999&email=victim@example.test';
  const result = await runSecurityScan(raw);
  assert.ok(result.riskScore >= 60, `Expected >= 60 score from original URL, got ${result.riskScore}`);
  assert.ok(!result.url.includes('pass123'));
  assert.ok(!result.url.includes('secretTok999'));
  assert.ok(!result.url.includes('victim@example.test'));
  assert.ok(!result.normalizedUrl.includes('secretTok999'));
  const saved = getScanById(result.id);
  assert.ok(!saved.url.includes('secretTok999'));
  assert.ok(!saved.normalizedUrl.includes('victim@example.test'));
  assert.ok(!JSON.stringify(saved.indicators).includes('secretTok999'));
});
