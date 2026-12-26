const SENSITIVE_PARAM_PATTERN =
  /^(token|access_token|id_token|refresh_token|pass|password|pwd|key|api_key|apikey|secret|client_secret|auth|authorization|session|session_id|sessionid|sid|cookie|jwt|bearer|code|otp|pin|ssn|email|mail|user|username|credit|card|cvv)$/i;

const EMAIL_PATTERN = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const USERINFO_PATTERN = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@\s:]+)(?::([^/@\s]*))?@/g;

function maskPlainText(text) {
  if (!text || typeof text !== 'string') return text;
  let out = text.replace(USERINFO_PATTERN, (_m, scheme, _u, pass) =>
    pass !== undefined ? `${scheme}***:***@` : `${scheme}***@`
  );
  out = out.replace(EMAIL_PATTERN, '[REDACTED_EMAIL]');
  out = out.replace(
    /([?&](?:token|access_token|id_token|refresh_token|pass|password|pwd|key|api_key|apikey|secret|client_secret|auth|authorization|session|session_id|sessionid|sid|cookie|jwt|bearer|code|otp|pin|ssn|email|mail)=)([^&#\s]+)/gi,
    '$1[REDACTED]'
  );
  return out;
}

/**
 * Masks sensitive values (userinfo credentials, tokens, passwords, keys,
 * session IDs, and email addresses) in a URL before saving, logging, caching,
 * reporting, or sending to external services.
 * Preserves the URL structure and non-sensitive query parameters.
 */
export function maskSensitiveUrl(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') return rawInput;
  const trimmed = rawInput.trim();
  if (!trimmed) return trimmed;

  try {
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`);

    if (parsed.username || parsed.password) {
      parsed.username = '***';
      if (parsed.password) parsed.password = '***';
    }

    if (parsed.pathname) {
      parsed.pathname = parsed.pathname.replace(EMAIL_PATTERN, '[REDACTED_EMAIL]');
    }

    if (parsed.search) {
      const nextParams = new URLSearchParams();
      for (const [k, v] of parsed.searchParams.entries()) {
        if (SENSITIVE_PARAM_PATTERN.test(k)) {
          nextParams.append(k, '[REDACTED]');
        } else {
          // Also mask emails or nested URLs containing secrets inside other param values
          nextParams.append(k, maskPlainText(v));
        }
      }
      parsed.search = nextParams.toString();
    }

    if (parsed.hash) {
      parsed.hash = maskPlainText(parsed.hash);
    }

    let result = parsed.toString();
    if (!hasScheme && result.startsWith('https://')) {
      result = result.slice(8);
    }
    // Restore readable bracket characters for [REDACTED] / [REDACTED_EMAIL]
    return result.replace(/%5BREDACTED(_EMAIL)?%5D/gi, (_m, suf) => `[REDACTED${suf || ''}]`);
  } catch {
    return maskPlainText(trimmed);
  }
}

export function maskSensitiveText(text) {
  return maskPlainText(text);
}
