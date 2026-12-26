import Redis from 'ioredis';
import { getRecentUserActivityFromDb } from '../db/database.js';

const memoryCache = new Map();
const memoryActivity = new Map();

let redisClient = null;
let redisAvailable = false;

function initRedis() {
  const url = process.env.REDIS_URL;
  if (!url) return;

  try {
    redisClient = new Redis(url, {
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      connectTimeout: 1000,
      retryStrategy: () => null,
    });
    redisClient.on('ready', () => {
      redisAvailable = true;
    });
    redisClient.on('error', () => {
      redisAvailable = false;
    });
    redisClient.on('end', () => {
      redisAvailable = false;
    });
    redisClient.connect().catch(() => {
      redisAvailable = false;
    });
  } catch {
    redisAvailable = false;
  }
}

initRedis();

const CACHE_NS = (process.env.REDIS_NAMESPACE || 'phishguard').trim();

function namespacedKey(key) {
  return `${CACHE_NS}:${key}`;
}

export function isRedisConnected() {
  return redisAvailable && redisClient?.status === 'ready';
}

export async function getCachedJson(key) {
  const nsKey = namespacedKey(key);
  if (isRedisConnected()) {
    try {
      const raw = await redisClient.get(nsKey);
      return raw ? JSON.parse(raw) : null;
    } catch {
      // Fall back to in-memory
    }
  }
  const entry = memoryCache.get(nsKey);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    memoryCache.delete(nsKey);
    return null;
  }
  return entry.value;
}

export async function setCachedJson(key, value, ttlSeconds = 120) {
  const nsKey = namespacedKey(key);
  if (isRedisConnected()) {
    try {
      await redisClient.set(nsKey, JSON.stringify(value), 'EX', ttlSeconds);
      return;
    } catch {
      // Fall back to in-memory
    }
  }
  memoryCache.set(nsKey, {
    value,
    expiresAt: Date.now() + ttlSeconds * 1000,
  });
}

export async function pushUserActivity(userId, activity) {
  if (!userId) return;
  const key = namespacedKey(`user:activity:${userId}`);

  if (isRedisConnected()) {
    try {
      await redisClient.lpush(key, JSON.stringify(activity));
      await redisClient.ltrim(key, 0, 9);
      await redisClient.expire(key, 60 * 60 * 24 * 7);
      return;
    } catch {
      // Fall back to in-memory
    }
  }

  const list = memoryActivity.get(userId) || [];
  list.unshift(activity);
  memoryActivity.set(userId, list.slice(0, 10));
}

export async function getUserRecentActivity(userId) {
  if (!userId) return [];
  const key = namespacedKey(`user:activity:${userId}`);

  if (isRedisConnected()) {
    try {
      const items = await redisClient.lrange(key, 0, 9);
      if (items.length > 0) {
        return items.map((i) => JSON.parse(i));
      }
      const rebuilt = getRecentUserActivityFromDb(userId, 10);
      if (rebuilt.length > 0) {
        await redisClient.del(key);
        for (const item of [...rebuilt].reverse()) {
          await redisClient.lpush(key, JSON.stringify(item));
        }
        await redisClient.ltrim(key, 0, 9);
        await redisClient.expire(key, 60 * 60 * 24 * 7);
      }
      return rebuilt;
    } catch {
      // Fall back to in-memory / DB
    }
  }

  const memList = memoryActivity.get(userId);
  if (memList && memList.length > 0) {
    return memList;
  }
  const rebuilt = getRecentUserActivityFromDb(userId, 10);
  if (rebuilt.length > 0) {
    memoryActivity.set(userId, rebuilt);
  }
  return rebuilt;
}
