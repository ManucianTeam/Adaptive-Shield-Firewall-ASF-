/**
 * ASF — Adaptive Shield Firewall
 * Race Protection Service: Top-level orchestrator integrating TemporalDetector,
 * LockManager, AtomicQueue, and Worker into a unified concurrency defense layer.
 */

import { TemporalDetector, TemporalAnomalyResult, TemporalDetectorConfig } from '../detectors/temporal-detector';
import { LockManager, LockStrategy, LockAcquisitionResult } from '../lock/lock-manager';
import { AtomicQueue, EnqueueOptions, Job, JobPriority } from '../queue/atomic-queue';
import { JobHandler, HandlerFn, MiddlewareFn } from '../queue/job-handler';
import { Worker, WorkerHealth, WorkerConfig } from '../queue/worker';

export interface RaceProtectionConfig {
  temporal: Partial<TemporalDetectorConfig>;
  lock: {
    defaultStrategy: LockStrategy;
    defaultTtlMs: number;
    defaultRetries: number;
    defaultRetryDelayMs: number;
  };
  worker: Partial<WorkerConfig>;
  enableTemporalDetection: boolean;
  enableQueueSerialization: boolean;
  enableDistributedLocking: boolean;
  blockOnAnomaly: boolean;
  anomalyConfidenceThreshold: number;
}

export interface RequestProtectionResult {
  allowed: boolean;
  reason: 'ALLOWED' | 'BLOCKED_ANOMALY' | 'LOCK_FAILED' | 'QUEUED';
  anomalyResult?: TemporalAnomalyResult;
  lockResult?: LockAcquisitionResult;
  jobId?: string;
  processingTimeMs: number;
}

export interface ProtectedExecutionOptions {
  lockResource?: string;
  lockStrategy?: LockStrategy;
  queueKey?: string;
  jobType?: string;
  jobPriority?: JobPriority;
  enqueueOptions?: EnqueueOptions;
}

export interface ServiceStats {
  totalRequests: number;
  blockedRequests: number;
  lockFailures: number;
  anomaliesDetected: number;
  blockRate: number;
  workerHealth: WorkerHealth | null;
}

const DEFAULT_CONFIG: RaceProtectionConfig = {
  temporal: {},
  lock: {
    defaultStrategy: 'redis',
    defaultTtlMs: 5_000,
    defaultRetries: 3,
    defaultRetryDelayMs: 100,
  },
  worker: {},
  enableTemporalDetection: true,
  enableQueueSerialization: true,
  enableDistributedLocking: true,
  blockOnAnomaly: true,
  anomalyConfidenceThreshold: 0.7,
};

export class RaceProtectionService {
  private readonly config: RaceProtectionConfig;
  private readonly temporalDetector: TemporalDetector;
  private readonly lockManager: LockManager;
  private readonly atomicQueue: AtomicQueue;
  private readonly jobHandler: JobHandler;
  private readonly worker: Worker;

  private stats: ServiceStats = {
    totalRequests: 0,
    blockedRequests: 0,
    lockFailures: 0,
    anomaliesDetected: 0,
    blockRate: 0,
    workerHealth: null,
  };

  constructor(
    lockManager: LockManager,
    config: Partial<RaceProtectionConfig> = {},
  ) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.temporalDetector = new TemporalDetector(this.config.temporal);
    this.lockManager = lockManager;
    this.atomicQueue = new AtomicQueue({ maxConcurrencyPerQueue: 1 });
    this.jobHandler = new JobHandler();
    this.worker = new Worker(this.atomicQueue, this.jobHandler, this.config.worker);
  }

  /**
   * Start background worker for queue processing.
   */
  public start(): void {
    if (this.config.enableQueueSerialization) {
      this.worker.start();
    }
  }

  /**
   * Graceful shutdown.
   */
  public async stop(): Promise<void> {
    await this.worker.stop();
  }

  /**
   * Evaluate an incoming request for race condition threats.
   * Returns whether the request should be allowed through.
   */
  public async evaluate(
    userId: string,
    endpoint: string,
    timestampMs: number = Date.now(),
  ): Promise<RequestProtectionResult> {
    const start = Date.now();
    this.stats.totalRequests++;

    // ── Step 1: Temporal anomaly detection ───────────────────────────────
    if (this.config.enableTemporalDetection) {
      const anomalyResult = this.temporalDetector.analyze(userId, endpoint, timestampMs);

      if (
        anomalyResult.isAnomaly &&
        anomalyResult.confidence >= this.config.anomalyConfidenceThreshold
      ) {
        this.stats.anomaliesDetected++;

        if (this.config.blockOnAnomaly) {
          this.stats.blockedRequests++;
          this.updateBlockRate();

          return {
            allowed: false,
            reason: 'BLOCKED_ANOMALY',
            anomalyResult,
            processingTimeMs: Date.now() - start,
          };
        }
      }
    }

    return {
      allowed: true,
      reason: 'ALLOWED',
      processingTimeMs: Date.now() - start,
    };
  }

  /**
   * Execute a function with full race protection:
   * temporal check → distributed lock → serialized execution.
   */
  public async protectedExecute<T>(
    userId: string,
    endpoint: string,
    fn: () => Promise<T>,
    options: ProtectedExecutionOptions = {},
  ): Promise<{ result: T | null; protection: RequestProtectionResult }> {
    const start = Date.now();

    // Step 1: Evaluate temporal threat
    const evalResult = await this.evaluate(userId, endpoint);
    if (!evalResult.allowed) {
      return { result: null, protection: evalResult };
    }

    // Step 2: Acquire distributed lock
    if (this.config.enableDistributedLocking && options.lockResource) {
      const lockResult = await this.lockManager.acquire(
        options.lockResource,
        options.lockStrategy ?? this.config.lock.defaultStrategy,
        {
          ttlMs: this.config.lock.defaultTtlMs,
          retries: this.config.lock.defaultRetries,
          retryDelayMs: this.config.lock.defaultRetryDelayMs,
        },
      );

      if (!lockResult.success) {
        this.stats.lockFailures++;
        this.stats.blockedRequests++;
        this.updateBlockRate();

        return {
          result: null,
          protection: {
            allowed: false,
            reason: 'LOCK_FAILED',
            lockResult,
            processingTimeMs: Date.now() - start,
          },
        };
      }

      // Execute under lock
      try {
        const { result } = await this.lockManager.withLock(
          options.lockResource,
          fn,
          options.lockStrategy,
        );
        return {
          result,
          protection: { allowed: true, reason: 'ALLOWED', lockResult, processingTimeMs: Date.now() - start },
        };
      } catch {
        if (lockResult.lockId) await this.lockManager.release(lockResult.lockId);
        throw new Error('Protected execution failed under lock');
      }
    }

    // Step 3: Queue serialization (if no lock but queue enabled)
    if (this.config.enableQueueSerialization && options.queueKey && options.jobType) {
      const job = this.atomicQueue.enqueue<() => Promise<T>>(
        options.queueKey,
        fn,
        options.enqueueOptions,
      );

      return {
        result: null,
        protection: {
          allowed: true,
          reason: 'QUEUED',
          jobId: job.id,
          processingTimeMs: Date.now() - start,
        },
      };
    }

    // Direct execution (no lock/queue configured)
    const result = await fn();
    return {
      result,
      protection: { allowed: true, reason: 'ALLOWED', processingTimeMs: Date.now() - start },
    };
  }

  /**
   * Register a job type handler for queue-based execution.
   */
  public registerJobHandler<T>(
    type: string,
    handler: HandlerFn<T>,
    middleware?: MiddlewareFn<T>[],
  ): void {
    this.jobHandler.register(type, handler, { middleware });
    this.worker.subscribe(type, type);
  }

  /**
   * Get current service stats.
   */
  public getStats(): ServiceStats {
    return {
      ...this.stats,
      workerHealth: this.config.enableQueueSerialization
        ? this.worker.getHealth()
        : null,
    };
  }

  /**
   * Manually evict stale temporal windows and expired locks.
   */
  public evict(): { temporalWindows: number; lockEntries: number } {
    return {
      temporalWindows: this.temporalDetector.evictStaleWindows(),
      lockEntries: this.lockManager.evictExpired(),
    };
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private updateBlockRate(): void {
    this.stats.blockRate =
      this.stats.totalRequests > 0
        ? parseFloat((this.stats.blockedRequests / this.stats.totalRequests).toFixed(4))
        : 0;
  }
}
