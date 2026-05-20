/**
 * ASF — Adaptive Shield Firewall
 * Job Handler: Typed handler registry and execution pipeline for AtomicQueue jobs.
 * Supports middleware hooks, timeout enforcement, and structured error classification.
 */

import { Job } from './atomic-queue';

export type HandlerFn<T = unknown, R = unknown> = (
  job: Job<T>,
  context: JobContext,
) => Promise<R>;

export type MiddlewareFn<T = unknown> = (
  job: Job<T>,
  context: JobContext,
  next: () => Promise<void>,
) => Promise<void>;

export interface JobContext {
  startedAt: number;
  timeoutMs: number;
  attempt: number;
  metadata: Record<string, unknown>;
}

export interface HandlerRegistration<T = unknown> {
  type: string;
  handler: HandlerFn<T>;
  timeoutMs: number;
  middleware: MiddlewareFn<T>[];
}

export interface JobExecutionResult<R = unknown> {
  success: boolean;
  jobId: string;
  type: string;
  result: R | null;
  error: string | null;
  durationMs: number;
  attempt: number;
}

export type JobErrorClass =
  | 'TIMEOUT'
  | 'HANDLER_NOT_FOUND'
  | 'EXECUTION_ERROR'
  | 'MIDDLEWARE_ERROR'
  | 'PAYLOAD_INVALID';

export class JobHandlerError extends Error {
  constructor(
    public readonly classification: JobErrorClass,
    message: string,
    public readonly jobId?: string,
  ) {
    super(message);
    this.name = 'JobHandlerError';
  }
}

export class JobHandler {
  private readonly handlers: Map<string, HandlerRegistration> = new Map();
  private readonly globalMiddleware: MiddlewareFn[] = [];
  private readonly defaultTimeoutMs: number;

  constructor(defaultTimeoutMs = 10_000) {
    this.defaultTimeoutMs = defaultTimeoutMs;
  }

  /**
   * Register a handler for a given job type.
   */
  public register<T, R = unknown>(
    type: string,
    handler: HandlerFn<T, R>,
    options: {
      timeoutMs?: number;
      middleware?: MiddlewareFn<T>[];
    } = {},
  ): this {
    this.handlers.set(type, {
      type,
      handler: handler as HandlerFn,
      timeoutMs: options.timeoutMs ?? this.defaultTimeoutMs,
      middleware: (options.middleware ?? []) as MiddlewareFn[],
    });
    return this;
  }

  /**
   * Register global middleware applied to all handlers.
   */
  public use(middleware: MiddlewareFn): this {
    this.globalMiddleware.push(middleware);
    return this;
  }

  /**
   * Execute a job using its registered handler.
   */
  public async execute<T, R = unknown>(
    job: Job<T>,
    type: string,
  ): Promise<JobExecutionResult<R>> {
    const start = Date.now();
    const registration = this.handlers.get(type);

    if (!registration) {
      throw new JobHandlerError(
        'HANDLER_NOT_FOUND',
        `No handler registered for type: "${type}"`,
        job.id,
      );
    }

    const context: JobContext = {
      startedAt: start,
      timeoutMs: registration.timeoutMs,
      attempt: job.retryCount + 1,
      metadata: {},
    };

    const allMiddleware: MiddlewareFn[] = [
      ...this.globalMiddleware,
      ...registration.middleware,
    ];

    try {
      const result = await this.runWithTimeout(
        this.applyMiddleware(job, context, allMiddleware, registration.handler),
        registration.timeoutMs,
        job.id,
      ) as R;

      return {
        success: true,
        jobId: job.id,
        type,
        result,
        error: null,
        durationMs: Date.now() - start,
        attempt: context.attempt,
      };
    } catch (err) {
      const error = err as Error;
      return {
        success: false,
        jobId: job.id,
        type,
        result: null,
        error: error.message,
        durationMs: Date.now() - start,
        attempt: context.attempt,
      };
    }
  }

  /**
   * Check if a handler is registered for a type.
   */
  public hasHandler(type: string): boolean {
    return this.handlers.has(type);
  }

  /**
   * List all registered handler types.
   */
  public registeredTypes(): string[] {
    return [...this.handlers.keys()];
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private async applyMiddleware<T>(
    job: Job<T>,
    context: JobContext,
    middleware: MiddlewareFn<T>[],
    handler: HandlerFn<T>,
  ): Promise<unknown> {
    let result: unknown;

    const compose = async (index: number): Promise<void> => {
      if (index >= middleware.length) {
        // All middleware exhausted — run actual handler
        result = await handler(job, context);
        return;
      }

      await middleware[index](job, context, () => compose(index + 1));
    };

    await compose(0);
    return result;
  }

  private runWithTimeout<T>(
    promise: Promise<T>,
    timeoutMs: number,
    jobId: string,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new JobHandlerError(
            'TIMEOUT',
            `Job ${jobId} exceeded timeout of ${timeoutMs}ms`,
            jobId,
          ),
        );
      }, timeoutMs);

      promise
        .then((v) => { clearTimeout(timer); resolve(v); })
        .catch((e) => { clearTimeout(timer); reject(e); });
    });
  }
}

// ─── Built-in Middleware ──────────────────────────────────────────────────────

/**
 * Logging middleware — logs job lifecycle events.
 */
export const loggingMiddleware: MiddlewareFn = async (job, context, next) => {
  const prefix = `[JobHandler] ${job.id} (attempt ${context.attempt})`;
  console.log(`${prefix} → START`);
  const start = Date.now();
  try {
    await next();
    console.log(`${prefix} → DONE in ${Date.now() - start}ms`);
  } catch (err) {
    console.error(`${prefix} → ERROR: ${(err as Error).message}`);
    throw err;
  }
};

/**
 * TTL guard middleware — refuses to process jobs that are already expired.
 */
export const ttlGuardMiddleware: MiddlewareFn = async (job, _context, next) => {
  const age = Date.now() - job.enqueuedAt;
  if (age > job.ttlMs) {
    throw new JobHandlerError(
      'TIMEOUT',
      `Job ${job.id} is stale (age: ${age}ms, ttl: ${job.ttlMs}ms)`,
      job.id,
    );
  }
  await next();
};

/**
 * Payload validation middleware — asserts payload is non-null.
 */
export const payloadValidationMiddleware: MiddlewareFn = async (job, _context, next) => {
  if (job.payload === null || job.payload === undefined) {
    throw new JobHandlerError(
      'PAYLOAD_INVALID',
      `Job ${job.id} has null/undefined payload`,
      job.id,
    );
  }
  await next();
};
