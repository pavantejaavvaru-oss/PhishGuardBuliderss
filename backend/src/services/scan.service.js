import crypto from 'node:crypto';
import { validateSubmittedUrl, validateRedirectDestination } from '../security/ssrf.js';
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
 * and WITHOUT opening it in a browser. Only runs if DNS resolved to public IPs.
 */
async function inspectRedirectSafely(normalizedUrl, dnsResult, timeoutMs = 3000) {
  if (dnsResult.dnsRebindingBlocked || (dnsResult.aRecords.length === 0 && dnsResult.aaaaRecords.length === 0)) {
    return {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      note: 'Skipped HTTP redirect probe (no public IP or blocked by SSRF/DNS rebinding guard).',
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(normalizedUrl, {
      method: 'HEAD',
      redirect: 'manual',
      signal: controller.signal,
      headers: { 'User-Agent': 'PhishGuard-Security-Scanner/2.0' },
    });
    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      let resolvedTarget;
      try {
        resolvedTarget = new URL(location, normalizedUrl).toString();
      } catch {
        resolvedTarget = location;
      }
      const validation = validateRedirectDestination(resolvedTarget);
      return {
        checked: true,
        statusCode: res.status,
        redirected: true,
        destination: resolvedTarget,
        destinationSafe: validation.safe,
        validationNote: validation.safe ? 'Redirect destination passed SSRF validation.' : validation.reason,
        note: 'Redirect inspected via HEAD without following.',
      };
    }
    return {
      checked: true,
      statusCode: res.status,
      redirected: false,
      destination: null,
      destinationSafe: true,
      note: `HTTP ${res.status} (no redirect).`,
    };
  } catch (err) {
    return {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      note: `Redirect probe skipped or timed out (${err.name === 'AbortError' ? 'timeout' : 'unreachable'}).`,
    };
  } finally {
    clearTimeout(timer);
  }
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
        { provider: 'Google Safe Browsing', target: normalizedUrl, available: false, status: 'not checked', reputation: 'not checked', summary: 'Safe Browsing not checked (network skipped by SSRF policy).' },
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
        url: normalizedUrl,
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

  // 6 & 8. Analyze phishing indicators & calculate explainable risk score
  const indicators = evaluateExplainableIndicators({
    parsedUrl: parsed,
    dnsResult,
    ipIntel,
    threatIntel,
  });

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
    url: rawUrl.trim(),
    normalizedUrl,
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

  // 9. Persist scan and historical observation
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
      url: normalizedUrl,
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
