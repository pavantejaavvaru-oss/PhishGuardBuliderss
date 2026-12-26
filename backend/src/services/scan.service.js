import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { validateSubmittedUrl, validateRedirectDestination, isPrivateOrReservedIP } from '../security/ssrf.js';
import { maskSensitiveUrl, maskSensitiveText } from '../security/privacy.js';
import { performSafeDnsLookup, parseDomainHierarchy } from './dns.service.js';
import { retrieveIpIntelligence } from './ipIntel.service.js';
import { queryThreatIntelligence } from './threatIntel.service.js';
import { evaluateExplainableIndicators } from './explainableDetector.service.js';
import { buildRelationshipGraph } from './relationship.service.js';
import { saveScanRecord, saveObservationRecord, getSetting } from '../db/database.js';
import { buildDomainTimeline } from './timeline.service.js';
import { pushUserActivity } from './cache.service.js';
import { findSimilarReferenceExamples } from './reference.service.js';

/**
 * Safely checks whether a URL returns an HTTP redirect WITHOUT following it
 * and WITHOUT opening it in a browser. Pins the outgoing socket strictly to
 * an already-validated public IP to eliminate DNS-rebinding TOCTOU windows.
 */
async function inspectRedirectSafely(normalizedUrl, dnsResult, timeoutMs = 3000) {
  const candidates = [...(dnsResult.aRecords || []), ...(dnsResult.aaaaRecords || [])].filter(
    (ip) => !isPrivateOrReservedIP(ip)
  );
  if (dnsResult.dnsRebindingBlocked || candidates.length === 0) {
    return {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      pinnedIp: null,
      note: 'Skipped HTTP redirect probe (no public IP or blocked by SSRF/DNS rebinding guard).',
    };
  }

  const parsed = new URL(normalizedUrl);
  const pinnedIp = candidates[0];
  const pinnedFamily = net.isIP(pinnedIp) === 6 ? 6 : 4;
  const isHttps = parsed.protocol === 'https:';
  const transport = isHttps ? https : http;
  const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;
  const reqPath = `${parsed.pathname || '/'}${parsed.search || ''}`;

  return new Promise((resolve) => {
    const req = transport.request(
      {
        hostname: parsed.hostname,
        port,
        path: reqPath,
        method: 'HEAD',
        timeout: timeoutMs,
        headers: {
          Host: parsed.host,
          'User-Agent': 'PhishGuard-Security-Scanner/2.0',
        },
        // Pin DNS resolution strictly to the previously validated public IP
        lookup: (_host, _opts, cb) => cb(null, pinnedIp, pinnedFamily),
        ...(isHttps ? { servername: parsed.hostname.replace(/^\[|\]$/g, '') } : {}),
      },
      (res) => {
        res.resume();
        const statusCode = res.statusCode || 0;
        const location = res.headers.location;
        if (statusCode >= 300 && statusCode < 400 && location) {
          let resolvedTarget;
          try {
            resolvedTarget = new URL(location, normalizedUrl).toString();
          } catch {
            resolvedTarget = location;
          }
          const validation = validateRedirectDestination(resolvedTarget);
          resolve({
            checked: true,
            statusCode,
            redirected: true,
            destination: maskSensitiveUrl(resolvedTarget),
            destinationSafe: validation.safe,
            pinnedIp,
            validationNote: validation.safe ? 'Redirect destination passed SSRF validation.' : validation.reason,
            note: 'Redirect inspected via HEAD with pinned public IP without following.',
          });
          return;
        }
        resolve({
          checked: true,
          statusCode,
          redirected: false,
          destination: null,
          destinationSafe: true,
          pinnedIp,
          note: `HTTP ${statusCode} (no redirect).`,
        });
      }
    );

    req.on('timeout', () => {
      req.destroy();
      resolve({
        checked: false,
        redirected: false,
        destination: null,
        destinationSafe: null,
        pinnedIp,
        note: 'Redirect probe timed out.',
      });
    });

    req.on('error', () => {
      resolve({
        checked: false,
        redirected: false,
        destination: null,
        destinationSafe: null,
        pinnedIp,
        note: 'Redirect probe unreachable.',
      });
    });

    req.end();
  });
}

export async function runSecurityScan(rawUrl, { checkRedirects = false, userId = null } = {}) {
  // 1. Validate submitted URL & SSRF check
  const urlValidation = validateSubmittedUrl(rawUrl);
  if (!urlValidation.valid) {
    const error = new Error(urlValidation.error);
    error.statusCode = 400;
    throw error;
  }

  const { parsed, normalizedUrl, hostname, protocol, isPrivateOrInternalHost, ssrfBlockReason } = urlValidation;
  const maskedUrl = maskSensitiveUrl(rawUrl.trim());
  const maskedNormalizedUrl = maskSensitiveUrl(normalizedUrl);
  const dnsTimeoutMs = Number(getSetting('dns_timeout_ms')) || 4000;
  const apiTimeoutMs = Number(getSetting('api_timeout_ms')) || 5000;

  let dnsResult;
  let ipIntel = [];
  let threatIntel;
  let redirectInfo;
  let networkSkipped = false;
  let networkSkippedReason = null;

  if (isPrivateOrInternalHost) {
    // Skip network checks for private/reserved/internal hosts; still run lexical analysis
    networkSkipped = true;
    networkSkippedReason = ssrfBlockReason;
    const hierarchy = parseDomainHierarchy(hostname);
    dnsResult = {
      ...hierarchy,
      aRecords: [],
      aaaaRecords: [],
      mxRecords: [],
      nsRecords: [],
      txtRecords: [],
      cnameRecords: [],
      blockedPrivateIps: hierarchy.isIpAddress ? [hostname] : [],
      dnsRebindingBlocked: false,
      lookupStatus: 'skipped_ssrf',
    };
    threatIntel = {
      providers: [
        { provider: 'VirusTotal', target: hierarchy.submittedDomain, available: false, status: 'not checked', reputation: 'not checked', summary: 'VirusTotal not checked (network skipped by SSRF policy).' },
        { provider: 'AbuseIPDB', target: null, available: false, status: 'not checked', reputation: 'not checked', summary: 'AbuseIPDB not checked (network skipped by SSRF policy).' },
        { provider: 'Google Safe Browsing', target: maskedNormalizedUrl, available: false, status: 'not checked', reputation: 'not checked', summary: 'Safe Browsing not checked (network skipped by SSRF policy).' },
      ],
      configuredCount: 0,
      availableCount: 0,
      domainReputation: 'not checked',
      ipReputation: 'not checked',
      summary: 'Network checks skipped by SSRF policy; lexical analysis completed.',
    };
    redirectInfo = {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      note: ssrfBlockReason,
    };
  } else {
    // 2-4. Parse URL components, normalize domain, perform safe DNS lookup
    dnsResult = await performSafeDnsLookup(hostname, dnsTimeoutMs);
    const allPublicIps = [...dnsResult.aRecords, ...dnsResult.aaaaRecords];

    if (dnsResult.lookupStatus === 'unresolved' || dnsResult.lookupStatus === 'blocked_private_ip') {
      networkSkipped = true;
      networkSkippedReason =
        dnsResult.lookupStatus === 'blocked_private_ip'
          ? 'DNS resolved to private/reserved IP space; network probes skipped.'
          : 'Host unresolved; IP and HTTP probes skipped.';
    }

    // 5 & 7. Retrieve IP intelligence & query configured threat intel APIs in parallel
    [ipIntel, threatIntel, redirectInfo] = await Promise.all([
      allPublicIps.length > 0 ? retrieveIpIntelligence(allPublicIps, apiTimeoutMs) : Promise.resolve([]),
      queryThreatIntelligence({
        url: maskedNormalizedUrl,
        domain: dnsResult.submittedDomain,
        ips: allPublicIps,
        timeoutMs: apiTimeoutMs,
      }),
      checkRedirects
        ? inspectRedirectSafely(normalizedUrl, dnsResult, 3000)
        : Promise.resolve({
            checked: false,
            redirected: false,
            destination: null,
            destinationSafe: null,
            note: 'Suspicious URLs are never automatically opened.',
          }),
    ]);
  }

  const allPublicIps = [...dnsResult.aRecords, ...dnsResult.aaaaRecords];

  // 6 & 8. Analyze phishing indicators on ORIGINAL URL in memory, then mask any echoed secrets
  const rawIndicators = evaluateExplainableIndicators({
    parsedUrl: parsed,
    dnsResult,
    ipIntel,
    threatIntel,
  });

  const indicators = {
    ...rawIndicators,
    indicators: rawIndicators.indicators.map((ind) => ({
      ...ind,
      explanation: maskSensitiveText(ind.explanation),
      evidence: (ind.evidence || []).map((ev) => maskSensitiveText(ev)),
    })),
  };

  // Build Domain-IP Relationship Graph strictly from observed DNS & IP intel
  const relationshipGraph = buildRelationshipGraph({
    submittedDomain: dnsResult.submittedDomain,
    dnsResult,
    ipIntel,
  });

  const scanId = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  const scanRecord = {
    id: scanId,
    userId,
    url: maskedUrl,
    normalizedUrl: maskedNormalizedUrl,
    submittedDomain: dnsResult.submittedDomain,
    rootDomain: dnsResult.rootDomain,
    subdomains: dnsResult.subdomains,
    protocol,
    riskScore: indicators.riskScore,
    riskLevel: indicators.riskLevel,
    isDemo: false,
    dns: dnsResult,
    ipIntel,
    indicators,
    threatIntel,
    relationshipGraph,
    redirectInfo,
    createdAt,
  };

  // 9. Persist masked scan and historical observation
  saveScanRecord(scanRecord);

  const primaryIp = ipIntel.find((i) => i.dataAvailable) || ipIntel[0] || null;
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId,
    userId,
    domain: dnsResult.submittedDomain,
    aRecords: dnsResult.aRecords,
    aaaaRecords: dnsResult.aaaaRecords,
    ips: allPublicIps,
    asn: primaryIp?.asn || null,
    hostingProvider: primaryIp?.hostingProvider || null,
    domainReputation: threatIntel.domainReputation,
    ipReputation: threatIntel.ipReputation,
    threatIntelSummary: threatIntel.summary,
    riskScore: indicators.riskScore,
    isDemo: false,
    observedAt: createdAt,
  });

  if (userId) {
    await pushUserActivity(userId, {
      type: 'scan',
      scanId,
      domain: dnsResult.submittedDomain,
      url: maskedNormalizedUrl,
      riskScore: indicators.riskScore,
      riskLevel: indicators.riskLevel,
      timestamp: createdAt,
    });
  }

  const timeline = buildDomainTimeline(dnsResult.submittedDomain, userId);

  const isIpHost = indicators.indicators.some((i) => i.id === 'ip_hostname' && i.detected);
  const hasBrandLookalike = indicators.indicators.some(
    (i) => (i.id === 'typosquatting' || i.id === 'brand_impersonation') && i.detected
  );
  const hasKeywords = indicators.indicators.some((i) => i.id === 'suspicious_url_structure' && i.detected);
  const similarExamples = findSimilarReferenceExamples({
    isIpHost,
    hasBrandLookalike,
    hasKeywords,
    hasPath: Boolean(parsed.pathname && parsed.pathname !== '/'),
    hasParams: Boolean(parsed.search),
    limit: 3,
  });

  return {
    ...scanRecord,
    networkSkipped,
    networkSkippedReason,
    timeline,
    similarExamples,
  };
}
