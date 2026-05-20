/**
 * ASF — Adaptive Shield Firewall
 * Transaction Lock: In-process mutex-style locking for serializing transactions
 * within a single Node.js instance. Uses a Promise-chain queue per resource key.
 */

import { randomBytes } from 'crypto';

export interface TransactionLockOptions {
  ttlMs: number;
  retries: number;
  retryDelayMs: number;
}

export interface TransactionLockHandle {
  lockId: string;
  resource: string;
  acquiredAt: number;
  expiresAt: number;
}

interface QueueEntry {
  resolve: (acquired: boolean) => void;
  token: string;
  expiresAt: number;
}

const DEFAULT_OPTIONS: TransactionLockOptions = {
  ttlMs: 5_000,
  retries: 3,
  retryDelayMs: 100,
};

export class TransactionLock {
  private readonly locks: Map<string, boolean> = new Map(); // resource → isLocked
  private readonly queue: Map<string, QueueEntry[]> = new Map(); // resource → waiters
  private readonly handles: Map<string, { resource: string; expiresAt: number }> = new Map();
  private readonly defaultOptions: TransactionLockOptions;

  constructor(options: Partial<TransactionLockOptions> = {}) {
    this.defaultOptions = { ...DEFAULT_OPTIONS, ...options };
  }

  /**
   * Acquire a transaction lock for `resource`.
   * Returns a TransactionLockHandle on success, null on failure.
   */
  public async acquire(
    resource: string,
    options: Partial<TransactionLockOptions> = {},
  ): Promise<TransactionLockHandle | null> {
    const opts = { ...this.defaultOptions, ...options };

    for (let attempt = 0; attempt <= opts.retries; attempt++) {
      const handle = await this.tryAcquireWithTimeout(resource, opts.ttlMs);
      if (handle) return handle;

      if (attempt < opts.retries) {
        await this.sleep(opts.retryDelayMs * (attempt + 1));
      }
    }

    return null;
  }

  /**
   * Release a lock by its lockId token.
   */
  public release(lockId: string): boolean {
    const entry = this.handles.get(lockId);
    if (!entry) return false;

    const { resource } = entry;
    this.handles.delete(lockId);
    this.locks.delete(resource);

    // Dequeue next waiter
    this.processQueue(resource);

    return true;
  }

  /**
   * Check whether a resource is currently locked.
   */
  public isLocked(resource: string): boolean {
    return this.locks.get(resource) === true;
  }

  /**
   * Execute a function atomically within a transaction lock.
   */
  public async withLock<T>(
    resource: string,
    fn: () => Promise<T>,
    options: Partial<TransactionLockOptions> = {},
  ): Promise<{ result: T | null; acquired: boolean }> {
    const handle = await this.acquire(resource, options);
    if (!handle) return { result: null, acquired: false };

    try {
      const result = await fn();
      return { result, acquired: true };
    } finally {
      this.release(handle.lockId);
    }
  }

  /**
   * Returns number of resources currently locked.
   */
  public activeLockCount(): number {
    return this.locks.size;
  }

  /**
   * Returns number of waiters queued across all resources.
   */
  public totalWaiters(): number {
    let count = 0;
    for (const q of this.queue.values()) count += q.length;
    return count;
  }

  /**
   * Forcibly evict expired locks and unblock queued waiters.
   */
  public evictExpired(): number {
    const now = Date.now();
    let evicted = 0;

    for (const [lockId, entry] of this.handles.entries()) {
      if (now > entry.expiresAt) {
        this.handles.delete(lockId);
        this.locks.delete(entry.resource);
        this.processQueue(entry.resource);
        evicted++;
      }
    }

    return evicted;
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private async tryAcquireWithTimeout(
    resource: string,
    ttlMs: number,
  ): Promise<TransactionLockHandle | null> {
    if (!this.locks.get(resource)) {
      // Resource is free — acquire immediately
      const token = this.generateToken();
      const now = Date.now();
      const expiresAt = now + ttlMs;

      this.locks.set(resource, true);
      this.handles.set(token, { resource, expiresAt });

      // Schedule auto-release after TTL to prevent deadlock
      setTimeout(() => {
        if (this.handles.has(token)) {
          this.handles.delete(token);
          this.locks.delete(resource);
          this.processQueue(resource);
        }
      }, ttlMs);

      return { lockId: token, resource, acquiredAt: now, expiresAt };
    }

    // Resource is locked — wait in queue with timeout
    return new Promise<TransactionLockHandle | null>((resolve) => {
      const token = this.generateToken();
      const expiresAt = Date.now() + ttlMs;

      const waiter: QueueEntry = {
        resolve: (acquired) => {
          if (!acquired) {
            resolve(null);
            return;
          }
          const now = Date.now();
          const newExpiry = now + ttlMs;
          this.handles.set(token, { resource, expiresAt: newExpiry });
          resolve({ lockId: token, resource, acquiredAt: now, expiresAt: newExpiry });
        },
        token,
        expiresAt,
      };

      if (!this.queue.has(resource)) this.queue.set(resource, []);
      this.queue.get(resource)!.push(waiter);

      // Timeout — remove from queue and resolve null
      setTimeout(() => {
        const q = this.queue.get(resource);
        if (q) {
          const idx = q.indexOf(waiter);
          if (idx !== -1) {
            q.splice(idx, 1);
            resolve(null);
          }
        }
      }, ttlMs);
    });
  }

  private processQueue(resource: string): void {
    const q = this.queue.get(resource);
    if (!q || q.length === 0) return;

    const now = Date.now();
    // Skip expired waiters
    while (q.length > 0 && now > q[0].expiresAt) {
      q.shift()!.resolve(false);
    }

    if (q.length === 0) {
      this.queue.delete(resource);
      return;
    }

    // Grant lock to next waiter
    const next = q.shift()!;
    this.locks.set(resource, true);
    next.resolve(true);

    if (q.length === 0) this.queue.delete(resource);
  }

  private generateToken(): string {
    return randomBytes(16).toString('hex');
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
