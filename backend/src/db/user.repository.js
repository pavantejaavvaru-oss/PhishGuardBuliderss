import crypto from 'node:crypto';
import db from './database.js';

export function createUser({ email, name, passwordHash = 'oauth', provider = null, providerId = null, avatarUrl = null }) {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const normalizedEmail = email.toLowerCase().trim();
  const trimmedName = (name || normalizedEmail.split('@')[0]).trim();
  db.prepare(`
    INSERT INTO users (id, email, name, password_hash, provider, provider_id, avatar_url, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, normalizedEmail, trimmedName, passwordHash, provider, providerId, avatarUrl, createdAt);
  return { id, email: normalizedEmail, name: trimmedName, provider, avatarUrl, createdAt };
}

export function upsertOAuthUser({ provider, providerId, email, emailVerified = false, name, avatarUrl = null }) {
  const byProvider = db
    .prepare('SELECT * FROM users WHERE provider = ? AND provider_id = ?')
    .get(provider, String(providerId));

  if (byProvider) {
    db.prepare('UPDATE users SET name = ?, avatar_url = ? WHERE id = ?').run(
      name || byProvider.name,
      avatarUrl || byProvider.avatar_url || null,
      byProvider.id
    );
    return {
      id: byProvider.id,
      email: byProvider.email,
      name: name || byProvider.name,
      provider,
      avatarUrl: avatarUrl || byProvider.avatar_url || null,
      createdAt: byProvider.created_at,
    };
  }

  const normalizedEmail = email.toLowerCase().trim();
  const byEmail = db.prepare('SELECT * FROM users WHERE email = ?').get(normalizedEmail);
  if (byEmail) {
    if (!emailVerified) {
      const err = new Error('Cannot link account: email address is not verified by the OAuth provider.');
      err.code = 'EMAIL_NOT_VERIFIED';
      throw err;
    }
    db.prepare('UPDATE users SET provider = ?, provider_id = ?, avatar_url = ?, name = ? WHERE id = ?').run(
      provider,
      String(providerId),
      avatarUrl || byEmail.avatar_url || null,
      name || byEmail.name,
      byEmail.id
    );
    return {
      id: byEmail.id,
      email: byEmail.email,
      name: name || byEmail.name,
      provider,
      avatarUrl: avatarUrl || byEmail.avatar_url || null,
      createdAt: byEmail.created_at,
    };
  }

  return createUser({
    email: normalizedEmail,
    name,
    passwordHash: 'oauth',
    provider,
    providerId: String(providerId),
    avatarUrl,
  });
}

export function findUserByEmail(email) {
  return db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase().trim()) || null;
}

export function findUserById(id) {
  const row = db
    .prepare('SELECT id, email, name, provider, avatar_url, created_at FROM users WHERE id = ?')
    .get(id);
  return row
    ? {
        id: row.id,
        email: row.email,
        name: row.name,
        provider: row.provider || null,
        avatarUrl: row.avatar_url || null,
        createdAt: row.created_at,
      }
    : null;
}

export function createSession({ userId, tokenHash, expiresAt }) {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  db.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, userId, tokenHash, expiresAt, createdAt);
  return { id, userId, expiresAt, createdAt };
}

export function findSessionByTokenHash(tokenHash) {
  return (
    db
      .prepare(`
        SELECT s.id as session_id, s.user_id, s.expires_at, u.email, u.name, u.provider, u.avatar_url
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
      `)
      .get(tokenHash) || null
  );
}

export function deleteSessionByTokenHash(tokenHash) {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
}

export function deleteExpiredSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(new Date().toISOString());
}
