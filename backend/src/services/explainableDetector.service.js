import net from 'node:net';

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'work', 'party', 'racing', 'loan', 'download', 'stream', 'bid', 'win',
  'support', 'review', 'country', 'kim', 'cricket', 'science', 'rest', 'bar',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
  'rb.gy', 'tiny.cc', 'v.gd', 'lnkd.in',
]);

const PROTECTED_BRANDS = [
  { brand: 'paypal', official: ['paypal.com', 'paypal.me'] },
  { brand: 'microsoft', official: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'] },
  { brand: 'google', official: ['google.com', 'gmail.com', 'accounts.google.com', 'googleapis.com'] },
  { brand: 'apple', official: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', official: ['amazon.com', 'amazon.co.uk', 'aws.amazon.com'] },
  { brand: 'netflix', official: ['netflix.com'] },
  { brand: 'facebook', official: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', official: ['instagram.com'] },
  { brand: 'linkedin', official: ['linkedin.com'] },
  { brand: 'chase', official: ['chase.com'] },
  { brand: 'wellsfargo', official: ['wellsfargo.com'] },
  { brand: 'bankofamerica', official: ['bankofamerica.com'] },
  { brand: 'coinbase', official: ['coinbase.com'] },
  { brand: 'binance', official: ['binance.com'] },
  { brand: 'dhl', official: ['dhl.com'] },
  { brand: 'fedex', official: ['fedex.com'] },
  { brand: 'usps', official: ['usps.com'] },
  { brand: 'dropbox', official: ['dropbox.com'] },
  { brand: 'github', official: ['github.com'] },
  { brand: 'cloudflare', official: ['cloudflare.com'] },
];

const CREDENTIAL_AND_URGENCY_TOKENS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'security', 'account',
  'update', 'confirm', 'suspend', 'locked', 'wallet', 'password', 'billing',
  'invoice', 'auth', 'urgent', 'immediately', 'expire', 'alert', 'recover',
  'restore', 'validate', 'identity', 'reset', 'unlock', 'redirect', 'fake',
  'credential',
];

const DATASET_ARTEFACT_TLDS = new Set(['test', 'invalid', 'example', 'localhost']);

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(str) {
  return str
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm');
}

export function getRiskBand(score) {
  if (score >= 80) return { level: 'critical', label: 'Critical' };
  if (score >= 60) return { level: 'high', label: 'High' };
  if (score >= 40) return { level: 'medium', label: 'Medium' };
  if (score >= 20) return { level: 'low', label: 'Low' };
  return { level: 'safe', label: 'Safe' };
}

export function evaluateExplainableIndicators({ parsedUrl, dnsResult = {}, threatIntel = { providers: [] } }) {
  const hostname = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const rootDomain = dnsResult.rootDomain || hostname;
  const rootSld = rootDomain.split('.')[0] || '';
  const subLabels = dnsResult.subLabels || [];
  const tld = dnsResult.tld || '';

  // Strip dataset artefact query param `sample=...` before lexical path/query inspection
  const cleanSearchParams = new URLSearchParams(parsedUrl.search);
  cleanSearchParams.delete('sample');
  const cleanSearch = cleanSearchParams.toString();
  const fullPathAndQuery = `${parsedUrl.pathname}${cleanSearch ? `?${cleanSearch}` : ''}`.toLowerCase();

  const indicators = [];

  // 1. IP-literal hostname
  const isIpHost = net.isIP(hostname) !== 0;
  indicators.push({
    id: 'ip_hostname',
    name: 'IP-literal host',
    detected: isIpHost,
    status: isIpHost ? 'triggered' : 'clear',
    explanation: isIpHost
      ? 'The URL uses a raw IP address instead of a registered domain name, a common technique to evade domain-based blocklists.'
      : 'The URL uses a standard domain name rather than a raw IP literal.',
    riskContribution: isIpHost ? 30 : 0,
    maxContribution: 30,
    evidence: isIpHost ? [`Hostname is raw IP literal: ${hostname}`] : [`Hostname: ${hostname}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 2. Embedded URL or IP in query parameters
  const embeddedUrlMatch = /(https?:\/\/|%3a%2f%2f)/i.test(cleanSearch);
  const embeddedIpMatch = /(?:\b|\D)(\d{1,3}\.){3}\d{1,3}(?:\b|\D)/.test(cleanSearch);
  const embeddedRedirectDetected = embeddedUrlMatch || embeddedIpMatch;
  const embeddedPoints = embeddedUrlMatch && embeddedIpMatch ? 30 : embeddedRedirectDetected ? 22 : 0;
  indicators.push({
    id: 'embedded_query_target',
    name: 'URL or IP embedded in query parameters',
    detected: embeddedRedirectDetected,
    status: embeddedRedirectDetected ? 'triggered' : 'clear',
    explanation: embeddedRedirectDetected
      ? 'Query parameters contain an embedded URL or IP address, typical of open-redirect abuse or hidden payload destinations.'
      : 'No embedded URL or IP address detected in query parameters.',
    riskContribution: embeddedPoints,
    maxContribution: 30,
    evidence: embeddedRedirectDetected ? [`Query string: ?${cleanSearch}`] : ['No embedded URL/IP in query'],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 3. Brand lookalikes (typosquatting / character swaps) & brand impersonation
  let typoMatch = null;
  if (!isIpHost && rootSld.length >= 4) {
    const sldTokens = [rootSld, ...rootSld.split('-').filter((t) => t.length >= 4)];
    for (const token of sldTokens) {
      const deHomoglyphed = normalizeHomoglyphs(token);
      for (const entry of PROTECTED_BRANDS) {
        if (entry.official.includes(rootDomain)) continue;
        const distRaw = levenshtein(token, entry.brand);
        const distNorm = levenshtein(deHomoglyphed, entry.brand);
        if (
          (distRaw > 0 && distRaw <= 2) ||
          (distNorm <= 1 && token !== entry.brand) ||
          (deHomoglyphed === entry.brand && token !== entry.brand)
        ) {
          typoMatch = { brand: entry.brand, dist: Math.min(distRaw, distNorm), rootDomain };
          break;
        }
      }
      if (typoMatch) break;
    }
  }
  indicators.push({
    id: 'typosquatting',
    name: 'Brand lookalike (character swaps)',
    detected: Boolean(typoMatch),
    status: typoMatch ? 'triggered' : 'clear',
    explanation: typoMatch
      ? `The root domain "${rootDomain}" closely resembles the protected brand "${typoMatch.brand}" (edit/homoglyph distance ${typoMatch.dist}).`
      : 'No close edit-distance or homoglyph similarity to monitored brand domains was detected.',
    riskContribution: typoMatch ? 24 : 0,
    maxContribution: 24,
    evidence: typoMatch
      ? [`Root domain "${typoMatch.rootDomain}" vs brand "${typoMatch.brand}" (distance: ${typoMatch.dist})`]
      : [`Evaluated root SLD "${rootSld}" against ${PROTECTED_BRANDS.length} protected brand signatures`],
    confidence: typoMatch ? 'high' : 'medium',
    dataAvailability: 'available',
  });

  let brandImpersonation = null;
  if (!isIpHost) {
    const subAndPath = `${subLabels.join('.')} ${parsedUrl.pathname}`.toLowerCase();
    for (const entry of PROTECTED_BRANDS) {
      if (entry.official.includes(rootDomain)) continue;
      if (rootSld.includes(entry.brand) || subAndPath.includes(entry.brand)) {
        brandImpersonation = entry.brand;
        break;
      }
    }
  }
  indicators.push({
    id: 'brand_impersonation',
    name: 'Brand impersonation',
    detected: Boolean(brandImpersonation),
    status: brandImpersonation ? 'triggered' : 'clear',
    explanation: brandImpersonation
      ? `The brand keyword "${brandImpersonation}" appears in the URL while the root domain "${rootDomain}" is not an official domain for that brand.`
      : 'No unauthorized brand keywords were observed in the domain, subdomains, or URL path.',
    riskContribution: brandImpersonation ? 20 : 0,
    maxContribution: 20,
    evidence: brandImpersonation
      ? [`Keyword "${brandImpersonation}" found in "${parsedUrl.href}"`, `Unrelated root domain: ${rootDomain}`]
      : [`Root domain "${rootDomain}" showed no brand-keyword mismatch`],
    confidence: brandImpersonation ? 'high' : 'medium',
    dataAvailability: 'available',
  });

  // 4. Punycode IDN
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  indicators.push({
    id: 'punycode_idn',
    name: 'Punycode / IDN domain',
    detected: hasPunycode,
    status: hasPunycode ? 'triggered' : 'clear',
    explanation: hasPunycode
      ? 'Hostname contains Punycode ("xn--") labels, which can be used for IDN homograph spoofing.'
      : 'No Punycode ("xn--") labels detected in hostname.',
    riskContribution: hasPunycode ? 18 : 0,
    maxContribution: 18,
    evidence: [hasPunycode ? `Punycode hostname: ${hostname}` : 'Standard ASCII hostname'],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 5. Deceptive / excessive subdomains
  const excessiveSubs = subLabels.length >= 3;
  indicators.push({
    id: 'excessive_subdomains',
    name: 'Deceptive subdomains',
    detected: excessiveSubs,
    status: excessiveSubs ? 'triggered' : 'clear',
    explanation: excessiveSubs
      ? `Hostname contains ${subLabels.length} subdomain levels (${subLabels.join('.')}), often used to push the true root domain out of view.`
      : `Hostname has ${subLabels.length} subdomain level(s), within normal bounds.`,
    riskContribution: excessiveSubs ? 14 : 0,
    maxContribution: 14,
    evidence: [`Subdomain depth: ${subLabels.length}`, `Labels: ${subLabels.length ? subLabels.join(', ') : 'none'}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 6. Many hyphens in hostname
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const manyHyphens = !isIpHost && hyphenCount >= 3;
  indicators.push({
    id: 'many_hyphens',
    name: 'Excessive hyphens in domain',
    detected: manyHyphens,
    status: manyHyphens ? 'triggered' : 'clear',
    explanation: manyHyphens
      ? `Hostname contains ${hyphenCount} hyphens, a pattern frequently used in generated phishing domains.`
      : `Hostname has ${hyphenCount} hyphen(s).`,
    riskContribution: manyHyphens ? 10 : 0,
    maxContribution: 10,
    evidence: [`Hyphen count: ${hyphenCount}`],
    confidence: 'medium',
    dataAvailability: 'available',
  });

  // 7. Suspicious TLD (never penalize .test / .invalid / .example / .localhost dataset artefacts)
  const hasSuspiciousTld = Boolean(tld && !DATASET_ARTEFACT_TLDS.has(tld) && SUSPICIOUS_TLDS.has(tld));
  indicators.push({
    id: 'suspicious_tld',
    name: 'Suspicious TLD',
    detected: hasSuspiciousTld,
    status: hasSuspiciousTld ? 'triggered' : 'clear',
    explanation: hasSuspiciousTld
      ? `Top-level domain ".${tld}" has a historically elevated abuse rate in phishing campaigns.`
      : tld
      ? `Top-level domain ".${tld}" is not on the high-abuse TLD watchlist.`
      : 'No TLD present (IP literal).',
    riskContribution: hasSuspiciousTld ? 10 : 0,
    maxContribution: 10,
    evidence: [tld ? `Observed TLD: .${tld}` : 'No TLD (IP address)'],
    confidence: 'medium',
    dataAvailability: 'available',
  });

  // 8. URL shortener
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(rootDomain);
  indicators.push({
    id: 'url_shortener',
    name: 'URL shortener',
    detected: isShortener,
    status: isShortener ? 'triggered' : 'clear',
    explanation: isShortener
      ? `Domain "${rootDomain}" is a known URL shortening service that obscures the final destination.`
      : 'Domain is not a recognized public URL shortening service.',
    riskContribution: isShortener ? 10 : 0,
    maxContribution: 10,
    evidence: [`Evaluated domain: ${rootDomain}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 9. Plain HTTP protocol
  const isHttp = parsedUrl.protocol === 'http:';
  indicators.push({
    id: 'http_protocol',
    name: 'Plain HTTP protocol',
    detected: isHttp,
    status: isHttp ? 'triggered' : 'clear',
    explanation: isHttp
      ? 'The URL uses unencrypted HTTP rather than HTTPS, exposing credentials or session data in transit.'
      : 'The URL specifies HTTPS transport.',
    riskContribution: isHttp ? 12 : 0,
    maxContribution: 12,
    evidence: [`Protocol: ${parsedUrl.protocol.replace(':', '').toUpperCase()}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 10. Credential & urgency words (path, query & non-official hostname), @ obfuscation, very long URL
  const pathMatched = CREDENTIAL_AND_URGENCY_TOKENS.filter((t) => fullPathAndQuery.includes(t));
  const isOfficialBrandDomain = PROTECTED_BRANDS.some((entry) => entry.official.includes(rootDomain));
  const hostMatched =
    !isIpHost && !isOfficialBrandDomain
      ? CREDENTIAL_AND_URGENCY_TOKENS.filter((t) => hostname.includes(t) && !pathMatched.includes(t))
      : [];
  const matchedTokens = [...pathMatched, ...hostMatched];
  const hasAtSymbol = parsedUrl.href.includes('@');
  const isLongUrl = parsedUrl.href.length > 100;
  // Require 2+ matched tokens when triggered solely by generic host keywords, so benign single-word pages stay Safe
  const tokenPoints = pathMatched.length > 0
    ? Math.min(20, matchedTokens.length * 10)
    : hostMatched.length >= 2
    ? Math.min(20, hostMatched.length * 8)
    : 0;
  const atPoints = hasAtSymbol ? 18 : 0;
  const longPoints = isLongUrl ? 10 : 0;
  const structurePoints = Math.min(28, tokenPoints + atPoints + longPoints);
  const structureTriggered = structurePoints > 0;

  indicators.push({
    id: 'suspicious_url_structure',
    name: 'Credential/urgency words, @ symbol & URL length',
    detected: structureTriggered,
    status: structureTriggered ? 'triggered' : 'clear',
    explanation: structureTriggered
      ? 'URL contains credential/urgency keywords, "@" userinfo obfuscation, or excessive length.'
      : 'URL path and query structure do not exhibit credential-lure keywords or obfuscation.',
    riskContribution: structurePoints,
    maxContribution: 28,
    evidence: [
      `URL length: ${parsedUrl.href.length} chars`,
      `Keywords: ${matchedTokens.length ? matchedTokens.join(', ') : 'none'}`,
      ...(hasAtSymbol ? ['Contains "@" userinfo obfuscation character'] : []),
    ],
    confidence: 'medium',
    dataAvailability: 'available',
  });

  // 10b. Brand impersonation / lookalike combination bonus (with credential words or plain HTTP)
  const hasBrandSignal = Boolean(typoMatch || brandImpersonation);
  const comboTriggered = hasBrandSignal && (structureTriggered || isHttp);
  const comboReasons = [];
  if (comboTriggered) {
    if (structureTriggered) comboReasons.push('credential/urgency keywords');
    if (isHttp) comboReasons.push('unencrypted HTTP');
  }
  indicators.push({
    id: 'brand_combo_bonus',
    name: 'Brand + credential/HTTP combination bonus',
    detected: comboTriggered,
    status: comboTriggered ? 'triggered' : 'clear',
    explanation: comboTriggered
      ? `Elevated risk: brand impersonation/lookalike combined with ${comboReasons.join(' and ')}.`
      : 'No combination of brand impersonation with credential words or plain HTTP was detected.',
    riskContribution: comboTriggered ? 15 : 0,
    maxContribution: 15,
    evidence: comboTriggered
      ? [`Brand signal: ${typoMatch?.brand || brandImpersonation}`, `Combined with: ${comboReasons.join(', ')}`]
      : ['Combination condition not met'],
    confidence: comboTriggered ? 'high' : 'medium',
    dataAvailability: 'available',
  });

  // 11. External threat intel (AbuseIPDB, VirusTotal, Safe Browsing) — "not checked" when unconfigured
  const abuseProvider = threatIntel.providers?.find((p) => p.provider === 'AbuseIPDB');
  const ipMalicious = abuseProvider?.available && (abuseProvider.reputation === 'malicious' || abuseProvider.reputation === 'suspicious');
  const ipPoints = abuseProvider?.reputation === 'malicious' ? 22 : abuseProvider?.reputation === 'suspicious' ? 12 : 0;
  indicators.push({
    id: 'malicious_ip_reputation',
    name: 'IP reputation (AbuseIPDB)',
    detected: Boolean(ipMalicious),
    status: !abuseProvider?.available ? 'not checked' : ipMalicious ? 'triggered' : 'clear',
    explanation: !abuseProvider?.available
      ? 'AbuseIPDB not checked (not configured or network check skipped).'
      : ipMalicious
      ? `AbuseIPDB flagged the resolved IP (${abuseProvider.target}) with ${abuseProvider.abuseConfidenceScore}% abuse confidence.`
      : `AbuseIPDB reported clean IP reputation (${abuseProvider.abuseConfidenceScore}% confidence).`,
    riskContribution: ipPoints,
    maxContribution: 22,
    evidence: [abuseProvider?.summary || 'AbuseIPDB: not checked'],
    confidence: abuseProvider?.available ? 'high' : 'Not applicable',
    dataAvailability: abuseProvider?.available ? 'available' : 'not checked',
  });

  const vtProvider = threatIntel.providers?.find((p) => p.provider === 'VirusTotal');
  const sbProvider = threatIntel.providers?.find((p) => p.provider === 'Google Safe Browsing');
  const domainFeedAvailable = Boolean(vtProvider?.available || sbProvider?.available);
  const domainMalicious =
    vtProvider?.reputation === 'malicious' ||
    sbProvider?.reputation === 'malicious' ||
    vtProvider?.reputation === 'suspicious';
  const domainPoints =
    vtProvider?.reputation === 'malicious' || sbProvider?.reputation === 'malicious'
      ? 25
      : vtProvider?.reputation === 'suspicious'
      ? 14
      : 0;
  indicators.push({
    id: 'malicious_domain_reputation',
    name: 'Domain reputation (VirusTotal / Safe Browsing)',
    detected: Boolean(domainMalicious),
    status: !domainFeedAvailable ? 'not checked' : domainMalicious ? 'triggered' : 'clear',
    explanation: !domainFeedAvailable
      ? 'Domain threat intelligence feeds not checked (not configured or network check skipped).'
      : domainMalicious
      ? 'One or more configured threat intelligence feeds flagged this domain/URL as malicious or suspicious.'
      : 'Configured domain threat intelligence feeds reported no malicious detections.',
    riskContribution: domainPoints,
    maxContribution: 25,
    evidence: [
      vtProvider?.summary || 'VirusTotal: not checked',
      sbProvider?.summary || 'Safe Browsing: not checked',
    ],
    confidence: domainFeedAvailable ? 'high' : 'Not applicable',
    dataAvailability: domainFeedAvailable ? 'available' : 'not checked',
  });

  // 12. DNS resolution & rebinding check (skip penalty for dataset artefact TLDs like .test / .invalid)
  const isDatasetTld = DATASET_ARTEFACT_TLDS.has(tld);
  const dnsRebinding = Boolean(dnsResult.dnsRebindingBlocked);
  const dnsNotChecked =
    dnsResult.lookupStatus === 'skipped_ssrf' ||
    dnsResult.lookupStatus === 'offline' ||
    !dnsResult.lookupStatus ||
    isDatasetTld;
  const dnsPoints = dnsRebinding ? 15 : 0;
  indicators.push({
    id: 'dns_resolution_anomaly',
    name: 'DNS resolution & SSRF/rebinding check',
    detected: dnsRebinding,
    status: dnsNotChecked ? 'not checked' : dnsRebinding ? 'triggered' : 'clear',
    explanation: dnsRebinding
      ? 'Domain resolved to private/reserved IP space, triggering DNS rebinding protection.'
      : dnsResult.lookupStatus === 'skipped_ssrf'
      ? 'Network DNS lookup skipped by SSRF policy (private/reserved/local host); lexical score computed.'
      : isDatasetTld
      ? `DNS lookup not applicable for reserved TLD ".${tld}".`
      : dnsNotChecked
      ? 'DNS lookup was not checked.'
      : dnsResult.lookupStatus === 'unresolved'
      ? 'Domain did not resolve to any public A or AAAA records.'
      : `Domain resolved to ${(dnsResult.aRecords || []).length} IPv4 and ${(dnsResult.aaaaRecords || []).length} IPv6 public address(es).`,
    riskContribution: dnsPoints,
    maxContribution: 15,
    evidence: [
      `Lookup status: ${dnsResult.lookupStatus || 'not checked'}`,
      ...(dnsResult.blockedPrivateIps?.length
        ? [`Blocked private IPs: ${dnsResult.blockedPrivateIps.join(', ')}`]
        : []),
    ],
    confidence: dnsNotChecked ? 'Not applicable' : 'high',
    dataAvailability: dnsNotChecked ? 'not checked' : 'available',
  });

  const rawScore = indicators.reduce((sum, ind) => sum + ind.riskContribution, 0);
  const riskScore = Math.min(100, rawScore);
  const band = getRiskBand(riskScore);

  return {
    riskScore,
    riskLevel: band.level,
    riskBandLabel: band.label,
    triggeredCount: indicators.filter((i) => i.detected).length,
    totalIndicators: indicators.length,
    heuristicDisclaimer:
      'This score is a heuristic assessment derived from lexical URL structure, DNS observations, and available threat intelligence feeds — it is not a mathematically verified probability of phishing.',
    indicators,
  };
}
