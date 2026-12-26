import net from 'node:net';

const LOCAL_HOSTNAMES = new Set(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback']);
const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.arpa', '.home', '.lan'];

/**
 * Checks whether an IPv4 address falls into private, loopback, link-local,
 * carrier-grade NAT, documentation, or multicast ranges.
 */
function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & reserved
  return false;
}

/**
 * Parses non-canonical IPv4 forms (decimal, octal, hex, short forms like 127.1).
 * Returns canonical dotted-quad string or null if not an IPv4 representation.
 */
function normalizeIPv4Candidate(input) {
  const clean = input.trim().toLowerCase();
  if (/^\d+$/.test(clean)) {
    const num = Number(clean);
    if (!Number.isInteger(num) || num < 0 || num > 0xffffffff) return null;
    return [
      (num >>> 24) & 255,
      (num >>> 16) & 255,
      (num >>> 8) & 255,
      num & 255,
    ].join('.');
  }
  if (/^0x[0-9a-f]+$/.test(clean)) {
    const num = Number.parseInt(clean, 16);
    if (!Number.isInteger(num) || num < 0 || num > 0xffffffff) return null;
    return [
      (num >>> 24) & 255,
      (num >>> 16) & 255,
      (num >>> 8) & 255,
      num & 255,
    ].join('.');
  }
  const parts = clean.split('.');
  if (parts.length < 2 || parts.length > 4) return null;
  const values = [];
  for (const part of parts) {
    if (!part) return null;
    let val;
    if (/^0x[0-9a-f]+$/.test(part)) {
      val = Number.parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (Number.isNaN(val) || val < 0) return null;
    values.push(val);
  }
  const last = values.pop();
  const maxLast = 2 ** ((4 - values.length) * 8) - 1;
  if (values.some((v) => v > 255) || last > maxLast) return null;
  const octets = [...values];
  const remaining = 4 - octets.length;
  for (let i = remaining - 1; i >= 0; i--) {
    octets.push((last >>> (i * 8)) & 255);
  }
  return octets.join('.');
}

/**
 * Checks whether an IPv6 address is loopback, unspecified, link-local,
 * unique-local (fc00::/7), multicast, or IPv4-mapped private IP (dotted or hex).
 */
function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1' || lower === '0:0:0:0:0:0:0:1' || lower === '0:0:0:0:0:0:0:0') return true;
  if (lower.includes('::ffff:') || lower.includes(':0:ffff:')) {
    const mapped = lower.split(':ffff:').pop() || '';
    if (net.isIPv4(mapped)) return isPrivateIPv4(mapped);
    // Hex-encoded IPv4-mapped IPv6, e.g. ::ffff:7f00:1 or ::ffff:a9fe:a9fe
    const hexParts = mapped.split(':');
    if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) {
      const hi = Number.parseInt(hexParts[0], 16);
      const lo = Number.parseInt(hexParts[1], 16);
      const dotted = `${(hi >>> 8) & 255}.${hi & 255}.${(lo >>> 8) & 255}.${lo & 255}`;
      return isPrivateIPv4(dotted);
    }
    return true;
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
    return true; // link-local fe80::/10
  }
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (lower.startsWith('ff')) return true; // multicast ff00::/8
  if (lower.startsWith('2001:db8:')) return true; // documentation
  return false;
}

export function isPrivateOrReservedIP(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.replace(/^\[|\]$/g, '').split('%')[0];
  const version = net.isIP(clean);
  if (version === 4) return isPrivateIPv4(clean);
  if (version === 6) return isPrivateIPv6(clean);
  const normalizedV4 = normalizeIPv4Candidate(clean);
  if (normalizedV4) return isPrivateIPv4(normalizedV4);
  return true;
}

export function validateSubmittedUrl(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    return { valid: false, error: 'URL is required.' };
  }
  const trimmed = rawInput.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return { valid: false, error: 'URL must be between 1 and 2048 characters.' };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: `Unsupported protocol "${parsed.protocol}". Only http: and https: are permitted.`,
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { valid: false, error: 'URL does not contain a valid hostname.' };
  }

  const isLocalHost = LOCAL_HOSTNAMES.has(hostname) || BLOCKED_SUFFIXES.some((s) => hostname.endsWith(s));
  const isIpLike = Boolean(net.isIP(hostname) || normalizeIPv4Candidate(hostname));
  if (!isLocalHost && !isIpLike && !hostname.includes('.')) {
    return { valid: false, error: 'Invalid URL syntax: hostname must include a domain dot or be a valid IP.' };
  }
  const isPrivateIp = isIpLike && isPrivateOrReservedIP(hostname);
  const ssrfBlockReason = isLocalHost
    ? `SSRF Protection: Local or internal hostname "${hostname}" is blocked from network requests.`
    : isPrivateIp
    ? `SSRF Protection: Private or reserved IP "${hostname}" is blocked from network requests.`
    : null;

  return {
    valid: true,
    parsed,
    normalizedUrl: parsed.toString(),
    hostname,
    protocol: parsed.protocol.replace(':', ''),
    isPrivateOrInternalHost: Boolean(ssrfBlockReason),
    ssrfBlockReason,
  };
}

export function validateRedirectDestination(targetUrl) {
  const check = validateSubmittedUrl(targetUrl);
  if (!check.valid) {
    return { safe: false, reason: check.error };
  }
  if (check.isPrivateOrInternalHost) {
    return { safe: false, reason: check.ssrfBlockReason };
  }
  return { safe: true, normalizedUrl: check.normalizedUrl, hostname: check.hostname };
}
