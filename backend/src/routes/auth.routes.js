import { Router } from 'express';
import crypto from 'node:crypto';
import rateLimit from 'express-rate-limit';
import {
  upsertOAuthUser,
  createSession,
  deleteSessionByTokenHash,
} from '../db/user.repository.js';
import {
  SESSION_COOKIE_NAME,
  hashSessionToken,
  requireAuth,
} from '../middleware/auth.middleware.js';

const router = Router();

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

const OAUTH_STATE_COOKIE = 'pg_oauth_state';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const STATE_TTL_MS = 10 * 60 * 1000;

function getUrls() {
  const frontendUrl = (process.env.FRONTEND_URL || 'http://localhost:4173').replace(/\/$/, '');
  const backendUrl = (process.env.BACKEND_URL || `http://localhost:${process.env.PORT || 3001}`).replace(/\/$/, '');
  return {
    frontendUrl,
    backendUrl,
    googleCallback: `${backendUrl}/api/auth/google/callback`,
    githubCallback: `${backendUrl}/api/auth/github/callback`,
  };
}

function getProviderConfig() {
  return {
    googleClientId: (process.env.GOOGLE_CLIENT_ID || '').trim(),
    googleClientSecret: (process.env.GOOGLE_CLIENT_SECRET || '').trim(),
    githubClientId: (process.env.GITHUB_CLIENT_ID || '').trim(),
    githubClientSecret: (process.env.GITHUB_CLIENT_SECRET || '').trim(),
  };
}

function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: SESSION_TTL_MS,
  });
}

function issueStateCookie(res, provider) {
  const state = `${provider}:${crypto.randomBytes(24).toString('hex')}`;
  res.cookie(OAUTH_STATE_COOKIE, state, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/api/auth',
    maxAge: STATE_TTL_MS,
  });
  return state;
}

function verifyAndClearState(req, res, expectedProvider) {
  const cookieState = req.cookies?.[OAUTH_STATE_COOKIE];
  const queryState = typeof req.query.state === 'string' ? req.query.state : '';
  res.clearCookie(OAUTH_STATE_COOKIE, { path: '/api/auth' });

  if (!cookieState || !queryState || cookieState !== queryState) return false;
  if (!cookieState.startsWith(`${expectedProvider}:`)) return false;
  return true;
}

function finishOAuthLogin(res, user) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  createSession({ userId: user.id, tokenHash: hashSessionToken(token), expiresAt });
  setSessionCookie(res, token);
  const { frontendUrl } = getUrls();
  return res.redirect(`${frontendUrl}/`);
}

function redirectAuthError(res, code) {
  const { frontendUrl } = getUrls();
  return res.redirect(`${frontendUrl}/?auth_error=${encodeURIComponent(code)}`);
}

// Public provider status so frontend knows what is configured
router.get('/providers', (_req, res) => {
  const cfg = getProviderConfig();
  const urls = getUrls();
  res.json({
    google: Boolean(cfg.googleClientId && cfg.googleClientSecret),
    github: Boolean(cfg.githubClientId && cfg.githubClientSecret),
    callbackUrls: {
      google: urls.googleCallback,
      github: urls.githubCallback,
    },
  });
});

// ─── Google OAuth 2.0 ──────────────────────────────────────────────
router.get('/google', authLimiter, (_req, res) => {
  const cfg = getProviderConfig();
  const urls = getUrls();
  if (!cfg.googleClientId || !cfg.googleClientSecret) {
    return redirectAuthError(res, 'google_not_configured');
  }
  const state = issueStateCookie(res, 'google');
  const params = new URLSearchParams({
    client_id: cfg.googleClientId,
    redirect_uri: urls.googleCallback,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    prompt: 'select_account',
  });
  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

router.get('/google/callback', authLimiter, async (req, res) => {
  try {
    if (req.query.error) {
      return redirectAuthError(res, 'google_cancelled');
    }
    if (!verifyAndClearState(req, res, 'google')) {
      return redirectAuthError(res, 'invalid_state');
    }
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    if (!code) {
      return redirectAuthError(res, 'missing_code');
    }

    const cfg = getProviderConfig();
    const urls = getUrls();

    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: cfg.googleClientId,
        client_secret: cfg.googleClientSecret,
        redirect_uri: urls.googleCallback,
        grant_type: 'authorization_code',
      }),
    });
   if (!tokenRes.ok) {
  const errBody = await tokenRes.text();
  console.error('Google token error:', tokenRes.status, errBody);
  return redirectAuthError(res, 'google_token_failed');
}
    const tokenJson = await tokenRes.json();
    if (!tokenJson.access_token) {
      return redirectAuthError(res, 'google_token_failed');
    }

    const profileRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${tokenJson.access_token}` },
    });
    if (!profileRes.ok) {
      return redirectAuthError(res, 'google_profile_failed');
    }
    const profile = await profileRes.json();
    if (!profile.sub || !profile.email) {
      return redirectAuthError(res, 'google_email_missing');
    }

    const emailVerified = profile.email_verified === true;
    if (!emailVerified) {
      return redirectAuthError(res, 'email_not_verified');
    }

    const user = upsertOAuthUser({
      provider: 'google',
      providerId: profile.sub,
      email: profile.email,
      emailVerified,
      name: profile.name || profile.email.split('@')[0],
      avatarUrl: profile.picture || null,
    });
    return finishOAuthLogin(res, user);
  } catch (err) {
    if (err?.code === 'EMAIL_NOT_VERIFIED') {
      return redirectAuthError(res, 'email_not_verified');
    }
    return redirectAuthError(res, 'google_error');
  }
});

// ─── GitHub OAuth 2.0 ──────────────────────────────────────────────
router.get('/github', authLimiter, (_req, res) => {
  const cfg = getProviderConfig();
  const urls = getUrls();
  if (!cfg.githubClientId || !cfg.githubClientSecret) {
    return redirectAuthError(res, 'github_not_configured');
  }
  const state = issueStateCookie(res, 'github');
  const params = new URLSearchParams({
    client_id: cfg.githubClientId,
    redirect_uri: urls.githubCallback,
    scope: 'read:user user:email',
    state,
  });
  res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
});

router.get('/github/callback', authLimiter, async (req, res) => {
  try {
    if (req.query.error) {
      return redirectAuthError(res, 'github_cancelled');
    }
    if (!verifyAndClearState(req, res, 'github')) {
      return redirectAuthError(res, 'invalid_state');
    }
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    if (!code) {
      return redirectAuthError(res, 'missing_code');
    }

    const cfg = getProviderConfig();
    const urls = getUrls();

    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        client_id: cfg.githubClientId,
        client_secret: cfg.githubClientSecret,
        code,
        redirect_uri: urls.githubCallback,
      }),
    });
    if (!tokenRes.ok) {
      return redirectAuthError(res, 'github_token_failed');
    }
    const tokenJson = await tokenRes.json();
    if (!tokenJson.access_token) {
      return redirectAuthError(res, 'github_token_failed');
    }

    const ghHeaders = {
      Authorization: `Bearer ${tokenJson.access_token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'PhishGuard-OAuth',
    };

    const profileRes = await fetch('https://api.github.com/user', { headers: ghHeaders });
    if (!profileRes.ok) {
      return redirectAuthError(res, 'github_profile_failed');
    }
    const profile = await profileRes.json();
    if (!profile.id) {
      return redirectAuthError(res, 'github_profile_failed');
    }

    let email = '';
    let emailVerified = false;
    const emailsRes = await fetch('https://api.github.com/user/emails', { headers: ghHeaders });
    if (emailsRes.ok) {
      const emails = await emailsRes.json();
      if (Array.isArray(emails)) {
        const primaryVerified = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified);
        if (primaryVerified?.email) {
          email = primaryVerified.email;
          emailVerified = true;
        }
      }
    }
    if (!email) {
      email = `${profile.login || profile.id}@users.noreply.github.com`;
      emailVerified = false;
    }

    const user = upsertOAuthUser({
      provider: 'github',
      providerId: profile.id,
      email,
      emailVerified,
      name: profile.name || profile.login || 'GitHub User',
      avatarUrl: profile.avatar_url || null,
    });
    return finishOAuthLogin(res, user);
  } catch (err) {
    if (err?.code === 'EMAIL_NOT_VERIFIED') {
      return redirectAuthError(res, 'email_not_verified');
    }
    return redirectAuthError(res, 'github_error');
  }
});

// ─── Session Management ────────────────────────────────────────────
router.post('/logout', (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (token && typeof token === 'string') {
    deleteSessionByTokenHash(hashSessionToken(token));
  }
  res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
  res.json({ loggedOut: true });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

export default router;
