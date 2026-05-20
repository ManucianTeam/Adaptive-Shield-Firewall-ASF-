/**
 * ASF — Adaptive Shield Firewall
 * Worker: Polling-based background worker that drains AtomicQueue channels
 * using registered JobHandlers. Supports graceful shutdown and health reporting.
 */

import { AtomicQueue, Job, QueueStats } from './atomic-queue';
import { JobHandler, JobExecutionResult } from './job-handler';

export type WorkerStatus = 'idle' | 'running' | 'draining' | 'stopped' | 'error';

export interface WorkerConfig {
  pollIntervalMs: number;
  maxJobsPerCycle: number;
  gracefulShutdownTimeoutMs: number;
  enableHealthChecks: boolean;
  healthCheckIntervalMs: number;
}

export interface WorkerHealth {
  status: WorkerStatus;
  uptime: number;
  totalProcessed: number;
  totalErrors: number;
  activeQueues: string[];
  queueStats: Record<string, QueueStats>;
  lastActivityAt: number | null;
  errorRate: number;
}

export interface WorkerSubscription {
  queueKey: string;
  jobType: string;
  concurrency: number;
}

const DEFAULT_CONFIG: WorkerConfig = {
  pollIntervalMs: 100,
  maxJobsPerCycle: 10,
  gracefulShutdownTimeoutMs: 10_000,
  enableHealthChecks: true,
  healthCheckIntervalMs: 5_000,
};

export class Worker {
  private readonly queue: AtomicQueue;
  private readonly handler: JobHandler;
  private readonly config: WorkerConfig;
  private readonly subscriptions: WorkerSubscription[] = [];

  private status: WorkerStatus = 'idle';
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private healthTimer: ReturnType<typeof setInterval> | null = null;
  private startedAt: number | null = null;
  private lastActivityAt: number | null = null;
  private totalProcessed = 0;
  private totalErrors = 0;
  private isShuttingDown = false;

  constructor(
    queue: AtomicQueue,
    handler: JobHandler,
    config: Partial<WorkerConfig> = {},
  ) {
    this.queue = queue;
    this.handler = handler;
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Subscribe to a queue key, processing jobs with the given type handler.
   */
  public subscribe(queueKey: string, jobType: string, concurrency = 1): this {
    this.subscriptions.push({ queueKey, jobType, concurrency });
    return this;
  }

  /**
   * Start the worker poll loop.
   */
  public start(): this {
    if (this.status === 'running') return this;

    this.status = 'running';
    this.startedAt = Date.now();
    this.isShuttingDown = false;

    this.pollTimer = setInterval(() => this.cycle(), this.config.pollIntervalMs);

    if (this.config.enableHealthChecks) {
      this.healthTimer = setInterval(
        () => this.runHealthCheck(),
        this.config.healthCheckIntervalMs,
      );
    }

    return this;
  }

  /**
   * Graceful shutdown — finishes in-flight jobs, stops polling.
   */
  public async stop(): Promise<void> {
    if (this.status === 'stopped') return;

    this.isShuttingDown = true;
    this.status = 'draining';

    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.healthTimer) clearInterval(this.healthTimer);

    // Wait for current jobs to finish
    const deadline = Date.now() + this.config.gracefulShutdownTimeoutMs;
    while (this.queue.activeQueues().some((k) => this.queue.depth(k) > 0)) {
      if (Date.now() > deadline) break;
      await this.sleep(100);
    }

    this.status = 'stopped';
    this.pollTimer = null;
    this.healthTimer = null;
  }

  /**
   * Get current worker health snapshot.
   */
  public getHealth(): WorkerHealth {
    const stats: Record<string, QueueStats> = {};
    for (const sub of this.subscriptions) {
      stats[sub.queueKey] = this.queue.getStats(sub.queueKey);
    }

    const uptime = this.startedAt ? Date.now() - this.startedAt : 0;

    return {
      status: this.status,
      uptime,
      totalProcessed: this.totalProcessed,
      totalErrors: this.totalErrors,
      activeQueues: this.subscriptions.map((s) => s.queueKey),
      queueStats: stats,
      lastActivityAt: this.lastActivityAt,
      errorRate:
        this.totalProcessed > 0
          ? parseFloat((this.totalErrors / this.totalProcessed).toFixed(4))
          : 0,
    };
  }

  /**
   * Pause the worker (stops polling without shutting down).
   */
  public pause(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.status = 'idle';
  }

  /**
   * Resume a paused worker.
   */
  public resume(): void {
    if (this.status === 'idle' && !this.isShuttingDown) {
      this.pollTimer = setInterval(() => this.cycle(), this.config.pollIntervalMs);
      this.status = 'running';
    }
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private async cycle(): Promise<void> {
    if (this.isShuttingDown) return;

    let processed = 0;

    for (const sub of this.subscriptions) {
      if (processed >= this.config.maxJobsPerCycle) break;

      const depth = this.queue.depth(sub.queueKey);
      if (depth === 0) continue;

      const result = await this.queue.processNext<unknown>(
        sub.queueKey,
        (job: Job<unknown>) => this.dispatchJob(job, sub.jobType),
      );

      if (result) {
        processed++;
        this.lastActivityAt = Date.now();
        this.totalProcessed++;

        if (result.status === 'failed') this.totalErrors++;
      }
    }
  }

  private async dispatchJob<T>(job: Job<T>, type: string): Promise<JobExecutionResult> {
    if (!this.handler.hasHandler(type)) {
      throw new Error(`[Worker] No handler registered for type: ${type}`);
    }

    return this.handler.execute(job, type);
  }

  private runHealthCheck(): void {
    const health = this.getHealth();
    if (health.errorRate > 0.5) {
      console.warn(`[Worker] High error rate: ${(health.errorRate * 100).toFixed(1)}%`);
    }
    if (health.status === 'error') {
      console.error('[Worker] Worker entered error state — restart required');
    }
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
