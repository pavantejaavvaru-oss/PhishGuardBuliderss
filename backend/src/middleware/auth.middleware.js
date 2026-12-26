import crypto from 'node:crypto';
import { findSessionByTokenHash, deleteSessionByTokenHash } from '../db/user.repository.js';

export const SESSION_COOKIE_NAME = 'pg_session';

export function hashSessionToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function requireAuth(req, res, next) {
  // Basic CSRF defense: verify Origin header on state-changing requests if present
  if (req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE' || req.method === 'PATCH') {
    const origin = req.headers.origin;
    const allowedOrigin = (process.env.FRONTEND_URL || 'http://localhost:4173').replace(/\/$/, '');
    if (origin && origin.replace(/\/$/, '') !== allowedOrigin) {
      return res.status(403).json({ error: 'CSRF check failed: invalid request origin.' });
    }
  }

  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (!token || typeof token !== 'string') {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  const tokenHash = hashSessionToken(token);
  const session = findSessionByTokenHash(tokenHash);
  if (!session) {
    return res.status(401).json({ error: 'Invalid or expired session.' });
  }

  if (new Date(session.expires_at).getTime() <= Date.now()) {
    deleteSessionByTokenHash(tokenHash);
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }

  req.user = {
    id: session.user_id,
    email: session.email,
    name: session.name,
    provider: session.provider || null,
    avatarUrl: session.avatar_url || null,
  };
  req.sessionTokenHash = tokenHash;
  next();
}
