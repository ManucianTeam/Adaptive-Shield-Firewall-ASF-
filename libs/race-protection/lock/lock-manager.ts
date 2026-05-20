/**
 * ASF — Adaptive Shield Firewall
 * Lock Manager: Coordinates distributed locking strategy selection and lifecycle
 * management across Redis-backed and in-process transaction locks.
 */

import { RedisLockService, RedisLockOptions, AcquiredLock } from './redis-lock.service';
import { TransactionLock, TransactionLockOptions } from './transaction-lock';

export type LockStrategy = 'redis' | 'transaction' | 'hybrid';

export interface LockManagerConfig {
  defaultStrategy: LockStrategy;
  defaultTtlMs: number;
  defaultRetries: number;
  defaultRetryDelayMs: number;
  enableMetrics: boolean;
}

export interface LockAcquisitionResult {
  success: boolean;
  lockId: string | null;
  strategy: LockStrategy;
  acquiredAt: number | null;
  expiresAt: number | null;
  error?: string;
}

export interface LockMetrics {
  totalAcquired: number;
  totalFailed: number;
  totalReleased: number;
  totalExpired: number;
  avgAcquireTimeMs: number;
  activeLocks: number;
}

const DEFAULT_CONFIG: LockManagerConfig = {
  defaultStrategy: 'redis',
  defaultTtlMs: 5_000,
  defaultRetries: 3,
  defaultRetryDelayMs: 100,
  enableMetrics: true,
};

export class LockManager {
  private readonly config: LockManagerConfig;
  private readonly redisLockService: RedisLockService;
  private readonly transactionLock: TransactionLock;
  private readonly activeLocks: Map<string, { strategy: LockStrategy; expiresAt: number }> =
    new Map();

  private metrics: LockMetrics = {
    totalAcquired: 0,
    totalFailed: 0,
    totalReleased: 0,
    totalExpired: 0,
    avgAcquireTimeMs: 0,
    activeLocks: 0,
  };
  private acquireTimeSamples: number[] = [];

  constructor(
    redisLockService: RedisLockService,
    transactionLock: TransactionLock,
    config: Partial<LockManagerConfig> = {},
  ) {
    this.redisLockService = redisLockService;
    this.transactionLock = transactionLock;
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Acquire a lock using the specified or default strategy.
   */
  public async acquire(
    resource: string,
    strategy: LockStrategy = this.config.defaultStrategy,
    options: Partial<RedisLockOptions & TransactionLockOptions> = {},
  ): Promise<LockAcquisitionResult> {
    const start = Date.now();

    try {
      let result: LockAcquisitionResult;

      switch (strategy) {
        case 'redis':
          result = await this.acquireRedis(resource, options);
          break;
        case 'transaction':
          result = await this.acquireTransaction(resource, options);
          break;
        case 'hybrid':
          result = await this.acquireHybrid(resource, options);
          break;
        default:
          return this.failResult(resource, strategy, `Unknown strategy: ${strategy}`);
      }

      if (result.success && result.lockId) {
        this.trackAcquire(result.lockId, strategy, result.expiresAt ?? 0, Date.now() - start);
      } else {
        this.metrics.totalFailed++;
      }

      return result;
    } catch (err) {
      this.metrics.totalFailed++;
      return this.failResult(resource, strategy, (err as Error).message);
    }
  }

  /**
   * Release a previously acquired lock.
   */
  public async release(lockId: string): Promise<boolean> {
    const entry = this.activeLocks.get(lockId);
    if (!entry) return false;

    let released = false;

    try {
      if (entry.strategy === 'redis' || entry.strategy === 'hybrid') {
        released = await this.redisLockService.release(lockId);
      } else {
        released = this.transactionLock.release(lockId);
      }
    } catch {
      released = false;
    }

    if (released) {
      this.activeLocks.delete(lockId);
      this.metrics.totalReleased++;
      this.metrics.activeLocks = this.activeLocks.size;
    }

    return released;
  }

  /**
   * Execute a function within a lock, then release automatically.
   */
  public async withLock<T>(
    resource: string,
    fn: () => Promise<T>,
    strategy: LockStrategy = this.config.defaultStrategy,
    options: Partial<RedisLockOptions & TransactionLockOptions> = {},
  ): Promise<{ result: T | null; lockResult: LockAcquisitionResult }> {
    const lockResult = await this.acquire(resource, strategy, options);

    if (!lockResult.success || !lockResult.lockId) {
      return { result: null, lockResult };
    }

    try {
      const result = await fn();
      return { result, lockResult };
    } finally {
      await this.release(lockResult.lockId);
    }
  }

  /**
   * Check if a lock is currently active.
   */
  public isLocked(lockId: string): boolean {
    const entry = this.activeLocks.get(lockId);
    if (!entry) return false;
    if (Date.now() > entry.expiresAt) {
      this.activeLocks.delete(lockId);
      this.metrics.totalExpired++;
      this.metrics.activeLocks = this.activeLocks.size;
      return false;
    }
    return true;
  }

  /**
   * Get current metrics snapshot.
   */
  public getMetrics(): LockMetrics {
    this.evictExpired();
    return { ...this.metrics, activeLocks: this.activeLocks.size };
  }

  /**
   * Evict all expired lock entries from the local tracking map.
   */
  public evictExpired(): number {
    const now = Date.now();
    let count = 0;
    for (const [id, entry] of this.activeLocks.entries()) {
      if (now > entry.expiresAt) {
        this.activeLocks.delete(id);
        this.metrics.totalExpired++;
        count++;
      }
    }
    this.metrics.activeLocks = this.activeLocks.size;
    return count;
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private async acquireRedis(
    resource: string,
    options: Partial<RedisLockOptions>,
  ): Promise<LockAcquisitionResult> {
    const lock: AcquiredLock | null = await this.redisLockService.acquire(resource, {
      ttlMs: options.ttlMs ?? this.config.defaultTtlMs,
      retries: options.retries ?? this.config.defaultRetries,
      retryDelayMs: options.retryDelayMs ?? this.config.defaultRetryDelayMs,
    });

    if (!lock) return this.failResult(resource, 'redis', 'Redis lock acquisition failed');

    return {
      success: true,
      lockId: lock.lockId,
      strategy: 'redis',
      acquiredAt: lock.acquiredAt,
      expiresAt: lock.expiresAt,
    };
  }

  private async acquireTransaction(
    resource: string,
    options: Partial<TransactionLockOptions>,
  ): Promise<LockAcquisitionResult> {
    const lock = await this.transactionLock.acquire(resource, {
      ttlMs: options.ttlMs ?? this.config.defaultTtlMs,
      retries: options.retries ?? this.config.defaultRetries,
      retryDelayMs: options.retryDelayMs ?? this.config.defaultRetryDelayMs,
    });

    if (!lock) return this.failResult(resource, 'transaction', 'Transaction lock acquisition failed');

    return {
      success: true,
      lockId: lock.lockId,
      strategy: 'transaction',
      acquiredAt: lock.acquiredAt,
      expiresAt: lock.expiresAt,
    };
  }

  private async acquireHybrid(
    resource: string,
    options: Partial<RedisLockOptions & TransactionLockOptions>,
  ): Promise<LockAcquisitionResult> {
    // Hybrid: attempt Redis first, fall back to transaction lock
    const redisResult = await this.acquireRedis(resource, options);
    if (redisResult.success) return { ...redisResult, strategy: 'hybrid' };

    const txResult = await this.acquireTransaction(resource, options);
    if (txResult.success) return { ...txResult, strategy: 'hybrid' };

    return this.failResult(resource, 'hybrid', 'Both Redis and transaction lock acquisition failed');
  }

  private trackAcquire(
    lockId: string,
    strategy: LockStrategy,
    expiresAt: number,
    acquireTimeMs: number,
  ): void {
    this.activeLocks.set(lockId, { strategy, expiresAt });
    this.metrics.totalAcquired++;
    this.metrics.activeLocks = this.activeLocks.size;

    if (this.config.enableMetrics) {
      this.acquireTimeSamples.push(acquireTimeMs);
      if (this.acquireTimeSamples.length > 1000) this.acquireTimeSamples.shift();
      this.metrics.avgAcquireTimeMs =
        this.acquireTimeSamples.reduce((a, b) => a + b, 0) / this.acquireTimeSamples.length;
    }
  }

  private failResult(
    resource: string,
    strategy: LockStrategy,
    error: string,
  ): LockAcquisitionResult {
    return {
      success: false,
      lockId: null,
      strategy,
      acquiredAt: null,
      expiresAt: null,
      error: `[LockManager] ${resource} — ${error}`,
    };
  }
}
