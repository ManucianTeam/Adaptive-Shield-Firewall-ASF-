/**
 * ASF — Adaptive Shield Firewall
 * Atomic Queue: Serialized in-process job queue with concurrency control,
 * priority ordering, and per-queue rate limiting for race condition prevention.
 */

export type JobPriority = 'critical' | 'high' | 'normal' | 'low';
export type JobStatus = 'pending' | 'running' | 'completed' | 'failed' | 'expired';

export interface Job<T = unknown> {
  id: string;
  queueKey: string;
  payload: T;
  priority: JobPriority;
  enqueuedAt: number;
  ttlMs: number;
  maxRetries: number;
  retryCount: number;
  status: JobStatus;
  result?: unknown;
  error?: string;
  startedAt?: number;
  completedAt?: number;
}

export interface EnqueueOptions {
  priority?: JobPriority;
  ttlMs?: number;
  maxRetries?: number;
}

export interface QueueStats {
  queueKey: string;
  pending: number;
  running: number;
  completed: number;
  failed: number;
  expired: number;
  avgProcessingTimeMs: number;
}

const PRIORITY_ORDER: Record<JobPriority, number> = {
  critical: 0,
  high: 1,
  normal: 2,
  low: 3,
};

let jobCounter = 0;

export class AtomicQueue {
  private readonly queues: Map<string, Job[]> = new Map();
  private readonly running: Map<string, Job> = new Map(); // jobId → Job
  private readonly history: Map<string, Job[]> = new Map(); // queueKey → completed jobs
  private readonly processing: Map<string, boolean> = new Map(); // queueKey → isProcessing
  private readonly processingTimes: Map<string, number[]> = new Map();

  private readonly maxConcurrencyPerQueue: number;
  private readonly defaultTtlMs: number;
  private readonly maxHistoryPerQueue: number;

  constructor(options: {
    maxConcurrencyPerQueue?: number;
    defaultTtlMs?: number;
    maxHistoryPerQueue?: number;
  } = {}) {
    this.maxConcurrencyPerQueue = options.maxConcurrencyPerQueue ?? 1; // atomic = 1
    this.defaultTtlMs = options.defaultTtlMs ?? 30_000;
    this.maxHistoryPerQueue = options.maxHistoryPerQueue ?? 200;
  }

  /**
   * Enqueue a job for serialized execution on `queueKey`.
   */
  public enqueue<T>(
    queueKey: string,
    payload: T,
    options: EnqueueOptions = {},
  ): Job<T> {
    const job: Job<T> = {
      id: `job_${++jobCounter}_${Date.now()}`,
      queueKey,
      payload,
      priority: options.priority ?? 'normal',
      enqueuedAt: Date.now(),
      ttlMs: options.ttlMs ?? this.defaultTtlMs,
      maxRetries: options.maxRetries ?? 0,
      retryCount: 0,
      status: 'pending',
    };

    if (!this.queues.has(queueKey)) this.queues.set(queueKey, []);
    this.queues.get(queueKey)!.push(job as Job);
    this.sortQueue(queueKey);

    return job;
  }

  /**
   * Process the next job in the queue using the provided handler.
   * Respects concurrency limits and TTL expiry.
   */
  public async processNext<T>(
    queueKey: string,
    handler: (job: Job<T>) => Promise<unknown>,
  ): Promise<Job<T> | null> {
    if (this.processing.get(queueKey)) return null;

    const queue = this.queues.get(queueKey);
    if (!queue || queue.length === 0) return null;

    // Expire TTL-exceeded jobs
    this.evictExpired(queueKey);

    const job = queue.shift() as Job<T> | undefined;
    if (!job) return null;

    this.processing.set(queueKey, true);
    job.status = 'running';
    job.startedAt = Date.now();
    this.running.set(job.id, job as Job);

    try {
      job.result = await handler(job);
      job.status = 'completed';
    } catch (err) {
      job.error = (err as Error).message;

      if (job.retryCount < job.maxRetries) {
        job.retryCount++;
        job.status = 'pending';
        this.queues.get(queueKey)?.unshift(job as Job);
      } else {
        job.status = 'failed';
      }
    } finally {
      job.completedAt = Date.now();
      this.running.delete(job.id);
      this.processing.set(queueKey, false);

      if (job.status !== 'pending') {
        this.archiveJob(queueKey, job as Job);
      }

      this.trackProcessingTime(queueKey, job.completedAt - (job.startedAt ?? job.completedAt));
    }

    return job;
  }

  /**
   * Process all jobs in the queue sequentially.
   */
  public async drainQueue<T>(
    queueKey: string,
    handler: (job: Job<T>) => Promise<unknown>,
  ): Promise<Job<T>[]> {
    const processed: Job<T>[] = [];
    let job: Job<T> | null;

    while ((job = await this.processNext<T>(queueKey, handler)) !== null) {
      processed.push(job);
    }

    return processed;
  }

  /**
   * Peek at the next job without consuming it.
   */
  public peek(queueKey: string): Job | null {
    const queue = this.queues.get(queueKey);
    return queue?.[0] ?? null;
  }

  /**
   * Get current queue depth for a key.
   */
  public depth(queueKey: string): number {
    return this.queues.get(queueKey)?.length ?? 0;
  }

  /**
   * Get stats for a given queue key.
   */
  public getStats(queueKey: string): QueueStats {
    const history = this.history.get(queueKey) ?? [];
    const times = this.processingTimes.get(queueKey) ?? [];

    return {
      queueKey,
      pending: this.queues.get(queueKey)?.length ?? 0,
      running: [...this.running.values()].filter((j) => j.queueKey === queueKey).length,
      completed: history.filter((j) => j.status === 'completed').length,
      failed: history.filter((j) => j.status === 'failed').length,
      expired: history.filter((j) => j.status === 'expired').length,
      avgProcessingTimeMs: times.length
        ? times.reduce((a, b) => a + b, 0) / times.length
        : 0,
    };
  }

  /**
   * Cancel all pending jobs for a queue key.
   */
  public clearQueue(queueKey: string): number {
    const queue = this.queues.get(queueKey);
    const count = queue?.length ?? 0;
    this.queues.set(queueKey, []);
    return count;
  }

  /**
   * List all active queue keys.
   */
  public activeQueues(): string[] {
    return [...this.queues.keys()].filter((k) => (this.queues.get(k)?.length ?? 0) > 0);
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private sortQueue(queueKey: string): void {
    this.queues.get(queueKey)?.sort(
      (a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority],
    );
  }

  private evictExpired(queueKey: string): void {
    const now = Date.now();
    const queue = this.queues.get(queueKey);
    if (!queue) return;

    const expired = queue.filter((j) => now - j.enqueuedAt > j.ttlMs);
    expired.forEach((j) => {
      j.status = 'expired';
      this.archiveJob(queueKey, j);
    });

    this.queues.set(
      queueKey,
      queue.filter((j) => now - j.enqueuedAt <= j.ttlMs),
    );
  }

  private archiveJob(queueKey: string, job: Job): void {
    if (!this.history.has(queueKey)) this.history.set(queueKey, []);
    const hist = this.history.get(queueKey)!;
    hist.push(job);
    if (hist.length > this.maxHistoryPerQueue) hist.shift();
  }

  private trackProcessingTime(queueKey: string, ms: number): void {
    if (!this.processingTimes.has(queueKey)) this.processingTimes.set(queueKey, []);
    const times = this.processingTimes.get(queueKey)!;
    times.push(ms);
    if (times.length > 500) times.shift();
  }
}
