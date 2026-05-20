/**
 * ASF — Adaptive Shield Firewall
 * Race Detector: Detects multi-vector race condition exploitation attempts
 * including concurrency flooding, time-of-check/time-of-use (TOCTOU),
 * and double-spend attack patterns.
 */

export type RaceAttackType =
  | 'CONCURRENCY_FLOOD'
  | 'TOCTOU_EXPLOIT'
  | 'DOUBLE_SPEND'
  | 'PARALLEL_SESSION_ABUSE'
  | 'ATOMIC_BYPASS_ATTEMPT'
  | 'COLLISION_AMPLIFICATION';

export interface RaceEvent {
  requestId: string;
  userId: string;
  endpoint: string;
  resource: string;   // target resource (e.g. account ID, order ID)
  timestampMs: number;
  processingStartMs?: number;
  processingEndMs?: number;
  sessionId?: string;
}

export interface RaceDetectionResult {
  isRaceCondition: boolean;
  attackType: RaceAttackType | null;
  confidence: number;
  concurrentCount: number;
  collisionProbability: number;
  affectedResource: string;
  recommendation: 'ALLOW' | 'SERIALIZE' | 'REJECT' | 'LOCKOUT';
  details: string;
}

export interface ResourceWindow {
  resource: string;
  userId: string;
  activeRequests: RaceEvent[];
  completedRequests: RaceEvent[];
  windowStartMs: number;
  peakConcurrency: number;
  totalCollisions: number;
}

export interface RaceDetectorConfig {
  windowMs: number;
  maxConcurrentPerResource: number;
  toctouWindowMs: number;         // window within which overlapping processing = TOCTOU
  doubleSpendWindowMs: number;    // same resource hit twice within this window = double spend
  collisionThreshold: number;     // concurrent requests triggering collision detection
  parallelSessionLimit: number;   // max concurrent sessions per user
}

const DEFAULT_CONFIG: RaceDetectorConfig = {
  windowMs: 10_000,
  maxConcurrentPerResource: 2,
  toctouWindowMs: 200,
  doubleSpendWindowMs: 1_000,
  collisionThreshold: 3,
  parallelSessionLimit: 5,
};

export class RaceDetector {
  private readonly config: RaceDetectorConfig;
  // key: `${userId}:${resource}`
  private readonly resourceWindows: Map<string, ResourceWindow> = new Map();
  // key: userId → session IDs
  private readonly userSessions: Map<string, Set<string>> = new Map();

  constructor(config: Partial<RaceDetectorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Record a request start and evaluate race condition risk.
   */
  public recordStart(event: RaceEvent): RaceDetectionResult {
    const key = `${event.userId}:${event.resource}`;
    const now = Date.now();

    let window = this.resourceWindows.get(key);
    if (!window || now - window.windowStartMs > this.config.windowMs) {
      window = this.initWindow(event.userId, event.resource, now);
      this.resourceWindows.set(key, window);
    }

    // Track session
    if (event.sessionId) {
      if (!this.userSessions.has(event.userId)) {
        this.userSessions.set(event.userId, new Set());
      }
      this.userSessions.get(event.userId)!.add(event.sessionId);
    }

    // Prune stale active requests
    window.activeRequests = window.activeRequests.filter(
      (r) => now - r.timestampMs < this.config.windowMs,
    );

    const concurrent = window.activeRequests.length;
    window.peakConcurrency = Math.max(window.peakConcurrency, concurrent + 1);

    // Evaluate before adding to active
    const result = this.evaluate(event, window, concurrent);

    // Add to active requests
    window.activeRequests.push(event);

    return result;
  }

  /**
   * Mark a request as completed (removes from active window).
   */
  public recordEnd(requestId: string, userId: string, resource: string): void {
    const key = `${userId}:${resource}`;
    const window = this.resourceWindows.get(key);
    if (!window) return;

    const idx = window.activeRequests.findIndex((r) => r.requestId === requestId);
    if (idx !== -1) {
      const completed = window.activeRequests.splice(idx, 1)[0];
      completed.processingEndMs = Date.now();
      window.completedRequests.push(completed);

      // Prune old completed requests
      if (window.completedRequests.length > 100) {
        window.completedRequests.shift();
      }
    }
  }

  /**
   * Get the current resource window for inspection.
   */
  public getWindow(userId: string, resource: string): ResourceWindow | undefined {
    return this.resourceWindows.get(`${userId}:${resource}`);
  }

  /**
   * Evict expired windows.
   */
  public evictStale(): number {
    const now = Date.now();
    let count = 0;
    for (const [key, window] of this.resourceWindows.entries()) {
      if (now - window.windowStartMs > this.config.windowMs * 3) {
        this.resourceWindows.delete(key);
        count++;
      }
    }
    return count;
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private evaluate(
    event: RaceEvent,
    window: ResourceWindow,
    concurrent: number,
  ): RaceDetectionResult {
    const now = event.timestampMs;

    // ── TOCTOU detection ──────────────────────────────────────────────────
    const overlapping = window.activeRequests.filter(
      (r) =>
        r.processingStartMs !== undefined &&
        r.processingEndMs === undefined &&
        Math.abs(r.timestampMs - now) < this.config.toctouWindowMs,
    );
    if (overlapping.length > 0) {
      window.totalCollisions++;
      return this.buildResult(
        true, 'TOCTOU_EXPLOIT', 0.9, concurrent + 1,
        this.calcCollisionProbability(window), event.resource, 'REJECT',
        `TOCTOU: ${overlapping.length} overlapping processing window(s) on resource ${event.resource}`,
      );
    }

    // ── Double spend detection ────────────────────────────────────────────
    const recentCompleted = window.completedRequests.filter(
      (r) => now - (r.processingEndMs ?? r.timestampMs) < this.config.doubleSpendWindowMs,
    );
    if (recentCompleted.length > 0 && concurrent > 0) {
      window.totalCollisions++;
      return this.buildResult(
        true, 'DOUBLE_SPEND', 0.85, concurrent + 1,
        this.calcCollisionProbability(window), event.resource, 'REJECT',
        `Double-spend: resource ${event.resource} re-requested ${recentCompleted.length}x within ${this.config.doubleSpendWindowMs}ms`,
      );
    }

    // ── Concurrency flood detection ───────────────────────────────────────
    if (concurrent >= this.config.maxConcurrentPerResource) {
      const confidence = Math.min(concurrent / (this.config.maxConcurrentPerResource * 2), 1);
      window.totalCollisions++;
      const isFlood = concurrent >= this.config.collisionThreshold;
      return this.buildResult(
        true, isFlood ? 'CONCURRENCY_FLOOD' : 'ATOMIC_BYPASS_ATTEMPT',
        confidence, concurrent + 1,
        this.calcCollisionProbability(window), event.resource,
        isFlood ? 'REJECT' : 'SERIALIZE',
        `${isFlood ? 'Concurrency flood' : 'Atomic bypass'}: ${concurrent} concurrent requests on resource ${event.resource}`,
      );
    }

    // ── Parallel session abuse ────────────────────────────────────────────
    const userSessionCount = this.userSessions.get(event.userId)?.size ?? 0;
    if (userSessionCount > this.config.parallelSessionLimit) {
      return this.buildResult(
        true, 'PARALLEL_SESSION_ABUSE', 0.7, concurrent + 1,
        this.calcCollisionProbability(window), event.resource, 'SERIALIZE',
        `Parallel session abuse: ${userSessionCount} concurrent sessions for user ${event.userId}`,
      );
    }

    // ── Collision amplification (historic pattern) ────────────────────────
    if (window.totalCollisions >= 5) {
      const confidence = Math.min(window.totalCollisions / 10, 1);
      return this.buildResult(
        true, 'COLLISION_AMPLIFICATION', confidence, concurrent + 1,
        this.calcCollisionProbability(window), event.resource, 'SERIALIZE',
        `Collision amplification: ${window.totalCollisions} total collisions on resource ${event.resource}`,
      );
    }

    return this.buildResult(
      false, null, 0, concurrent + 1, 0, event.resource, 'ALLOW', 'No race condition detected',
    );
  }

  private calcCollisionProbability(window: ResourceWindow): number {
    const total = window.completedRequests.length + window.activeRequests.length;
    if (total === 0) return 0;
    return Math.min(window.totalCollisions / total, 1);
  }

  private buildResult(
    isRaceCondition: boolean,
    attackType: RaceAttackType | null,
    confidence: number,
    concurrentCount: number,
    collisionProbability: number,
    affectedResource: string,
    recommendation: RaceDetectionResult['recommendation'],
    details: string,
  ): RaceDetectionResult {
    return {
      isRaceCondition,
      attackType,
      confidence: parseFloat(confidence.toFixed(4)),
      concurrentCount,
      collisionProbability: parseFloat(collisionProbability.toFixed(4)),
      affectedResource,
      recommendation,
      details,
    };
  }

  private initWindow(userId: string, resource: string, now: number): ResourceWindow {
    return {
      resource,
      userId,
      activeRequests: [],
      completedRequests: [],
      windowStartMs: now,
      peakConcurrency: 0,
      totalCollisions: 0,
    };
  }
}
