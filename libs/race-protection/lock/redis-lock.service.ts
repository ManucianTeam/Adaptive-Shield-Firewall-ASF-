/**
 * ASF — Adaptive Shield Firewall
 * Redis Lock Service: Distributed locking via Redis SET NX PX (Redlock-compatible).
 * Implements retry backoff, TTL management, and lock token validation.
 */

import { randomBytes } from 'crypto';

export interface RedisLockOptions {
  ttlMs: number;
  retries: number;
  retryDelayMs: number;
}

export interface AcquiredLock {
  lockId: string;          // unique token for ownership proof
  resource: string;        // the Redis key locked
  acquiredAt: number;
  expiresAt: number;
}

/**
 * Minimal Redis client interface — compatible with ioredis or node-redis.
 */
export interface IRedisClient {
  set(
    key: string,
    value: string,
    mode: 'PX',
    ttl: number,
    flag: 'NX',
  ): Promise<'OK' | null>;
  get(key: string): Promise<string | null>;
  eval(script: string, numkeys: number, ...args: string[]): Promise<unknown>;
  del(key: string): Promise<number>;
}

/**
 * Lua script for atomic lock release — only releases if token matches.
 */
const RELEASE_SCRIPT = `
if redis.call("get", KEYS[1]) == ARGV[1] then
  return redis.call("del", KEYS[1])
else
  return 0
end
`;

const LOCK_PREFIX = 'asf:lock:';

export class RedisLockService {
  private readonly client: IRedisClient;
  private readonly defaultOptions: RedisLockOptions;

  constructor(
    client: IRedisClient,
    defaults: Partial<RedisLockOptions> = {},
  ) {
    this.client = client;
    this.defaultOptions = {
      ttlMs: defaults.ttlMs ?? 5_000,
      retries: defaults.retries ?? 3,
      retryDelayMs: defaults.retryDelayMs ?? 100,
    };
  }

  /**
   * Acquire a distributed Redis lock for `resource`.
   * Returns an AcquiredLock on success, null on failure after retries.
   */
  public async acquire(
    resource: string,
    options: Partial<RedisLockOptions> = {},
  ): Promise<AcquiredLock | null> {
    const opts = { ...this.defaultOptions, ...options };
    const key = `${LOCK_PREFIX}${resource}`;
    const token = this.generateToken();

    for (let attempt = 0; attempt <= opts.retries; attempt++) {
      const result = await this.tryAcquire(key, token, opts.ttlMs);
      if (result) {
        const now = Date.now();
        return {
          lockId: token,
          resource: key,
          acquiredAt: now,
          expiresAt: now + opts.ttlMs,
        };
      }

      if (attempt < opts.retries) {
        await this.sleep(opts.retryDelayMs * Math.pow(2, attempt)); // exponential backoff
      }
    }

    return null;
  }

  /**
   * Release a lock by key + token — atomic via Lua script.
   */
  public async release(token: string, resource?: string): Promise<boolean> {
    // If resource passed directly, use it; else scan active (caller should track resource)
    const key = resource ?? token; // caller must pass resource when token-only
    try {
      const result = await this.client.eval(RELEASE_SCRIPT, 1, key, token);
      return result === 1;
    } catch {
      return false;
    }
  }

  /**
   * Release by AcquiredLock object (preferred — carries resource).
   */
  public async releaseLock(lock: AcquiredLock): Promise<boolean> {
    try {
      const result = await this.client.eval(
        RELEASE_SCRIPT,
        1,
        lock.resource,
        lock.lockId,
      );
      return result === 1;
    } catch {
      return false;
    }
  }

  /**
   * Check if a lock is still held for a resource.
   */
  public async isLocked(resource: string): Promise<boolean> {
    const key = `${LOCK_PREFIX}${resource}`;
    const value = await this.client.get(key);
    return value !== null;
  }

  /**
   * Get the current token holder for a resource (for debugging).
   */
  public async getLockToken(resource: string): Promise<string | null> {
    const key = `${LOCK_PREFIX}${resource}`;
    return this.client.get(key);
  }

  /**
   * Execute a function within a lock, releasing on completion.
   */
  public async withLock<T>(
    resource: string,
    fn: (lock: AcquiredLock) => Promise<T>,
    options: Partial<RedisLockOptions> = {},
  ): Promise<{ result: T | null; acquired: boolean; lock: AcquiredLock | null }> {
    const lock = await this.acquire(resource, options);
    if (!lock) return { result: null, acquired: false, lock: null };

    try {
      const result = await fn(lock);
      return { result, acquired: true, lock };
    } finally {
      await this.releaseLock(lock);
    }
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private async tryAcquire(key: string, token: string, ttlMs: number): Promise<boolean> {
    try {
      const result = await this.client.set(key, token, 'PX', ttlMs, 'NX');
      return result === 'OK';
    } catch {
      return false;
    }
  }

  private generateToken(): string {
    return randomBytes(20).toString('hex');
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
