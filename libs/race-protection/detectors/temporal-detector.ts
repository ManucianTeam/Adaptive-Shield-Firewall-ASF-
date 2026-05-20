/**
 * ASF — Adaptive Shield Firewall
 * Temporal Detector: Detects time-based concurrency anomalies and replay attacks
 * via sliding window analysis and entropy-based temporal drift modeling.
 */

export interface TemporalWindow {
  userId: string;
  endpoint: string;
  timestamps: number[];
  windowStartMs: number;
  requestCount: number;
  minIntervalMs: number;
  maxIntervalMs: number;
  avgIntervalMs: number;
  entropyScore: number;
}

export interface TemporalAnomalyResult {
  isAnomaly: boolean;
  anomalyType: TemporalAnomalyType | null;
  confidence: number; // 0–1
  driftScore: number;
  replayProbability: number;
  burstScore: number;
  details: string;
}

export type TemporalAnomalyType =
  | 'REPLAY_ATTACK'
  | 'CONCURRENCY_BURST'
  | 'TEMPORAL_DRIFT'
  | 'INTERVAL_COLLAPSE'
  | 'CLOCK_SKEW';

export interface TemporalDetectorConfig {
  windowSizeMs: number;          // e.g. 5000 (5 seconds)
  maxRequestsPerWindow: number;  // e.g. 10
  minIntervalMs: number;         // minimum allowed ms between requests
  replayWindowMs: number;        // window within which duplicate timestamps are flagged
  driftThreshold: number;        // 0–1, how much variance is tolerable
  burstThreshold: number;        // requests per second triggering burst flag
  clockSkewToleranceMs: number;  // tolerated clock skew
}

const DEFAULT_CONFIG: TemporalDetectorConfig = {
  windowSizeMs: 5_000,
  maxRequestsPerWindow: 20,
  minIntervalMs: 50,
  replayWindowMs: 500,
  driftThreshold: 0.75,
  burstThreshold: 10,
  clockSkewToleranceMs: 3_000,
};

export class TemporalDetector {
  private readonly config: TemporalDetectorConfig;
  // key: `${userId}:${endpoint}` → sliding window
  private readonly windowMap: Map<string, TemporalWindow> = new Map();

  constructor(config: Partial<TemporalDetectorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Records a request and evaluates temporal anomalies.
   */
  public analyze(
    userId: string,
    endpoint: string,
    requestTimestampMs: number = Date.now(),
  ): TemporalAnomalyResult {
    const key = `${userId}:${endpoint}`;
    const now = Date.now();

    // Clock skew check
    const skew = Math.abs(requestTimestampMs - now);
    if (skew > this.config.clockSkewToleranceMs) {
      return this.buildResult(true, 'CLOCK_SKEW', 0.95, 0, 0, 1,
        `Clock skew detected: ${skew}ms delta exceeds tolerance of ${this.config.clockSkewToleranceMs}ms`);
    }

    let window = this.windowMap.get(key);

    // Expire old window
    if (!window || now - window.windowStartMs > this.config.windowSizeMs) {
      window = this.initWindow(userId, endpoint, now);
      this.windowMap.set(key, window);
    }

    // Replay detection — duplicate or near-duplicate timestamps
    const replayDetected = window.timestamps.some(
      (t) => Math.abs(t - requestTimestampMs) < this.config.replayWindowMs,
    );
    if (replayDetected) {
      const confidence = this.calcReplayConfidence(window.timestamps, requestTimestampMs);
      return this.buildResult(true, 'REPLAY_ATTACK', confidence, 0, confidence, 0,
        `Replay attack probability high: timestamp within ${this.config.replayWindowMs}ms of prior request`);
    }

    // Update window
    window.timestamps.push(requestTimestampMs);
    window.requestCount++;

    // Recalculate intervals
    this.recalcIntervals(window);

    // Entropy score
    window.entropyScore = this.calcEntropy(window.timestamps);

    // Burst detection
    const rps = window.requestCount / (this.config.windowSizeMs / 1_000);
    const burstScore = Math.min(rps / this.config.burstThreshold, 1);

    if (rps > this.config.burstThreshold) {
      return this.buildResult(true, 'CONCURRENCY_BURST', burstScore, 0, 0, burstScore,
        `Burst score ${burstScore.toFixed(2)}: ${rps.toFixed(1)} req/s exceeds threshold of ${this.config.burstThreshold}`);
    }

    // Interval collapse
    if (window.minIntervalMs < this.config.minIntervalMs && window.timestamps.length > 2) {
      const confidence = 1 - (window.minIntervalMs / this.config.minIntervalMs);
      return this.buildResult(true, 'INTERVAL_COLLAPSE', confidence, 0, 0, confidence,
        `Interval collapse: min interval ${window.minIntervalMs}ms < threshold ${this.config.minIntervalMs}ms`);
    }

    // Temporal drift — high variance relative to mean (coefficient of variation)
    const driftScore = this.calcDriftScore(window);
    if (driftScore > this.config.driftThreshold && window.timestamps.length > 3) {
      return this.buildResult(true, 'TEMPORAL_DRIFT', driftScore, driftScore, 0, 0,
        `Temporal drift score ${driftScore.toFixed(2)} exceeds threshold ${this.config.driftThreshold}`);
    }

    return this.buildResult(false, null, 0, driftScore, 0, burstScore,
      'No temporal anomaly detected');
  }

  /**
   * Returns current window state for a key (for observability/debugging).
   */
  public getWindow(userId: string, endpoint: string): TemporalWindow | undefined {
    return this.windowMap.get(`${userId}:${endpoint}`);
  }

  /**
   * Clears stale windows older than the configured window size.
   */
  public evictStaleWindows(): number {
    const now = Date.now();
    let evicted = 0;
    for (const [key, window] of this.windowMap.entries()) {
      if (now - window.windowStartMs > this.config.windowSizeMs * 2) {
        this.windowMap.delete(key);
        evicted++;
      }
    }
    return evicted;
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private initWindow(userId: string, endpoint: string, now: number): TemporalWindow {
    return {
      userId,
      endpoint,
      timestamps: [],
      windowStartMs: now,
      requestCount: 0,
      minIntervalMs: Infinity,
      maxIntervalMs: 0,
      avgIntervalMs: 0,
      entropyScore: 0,
    };
  }

  private recalcIntervals(window: TemporalWindow): void {
    const ts = window.timestamps;
    if (ts.length < 2) return;

    const intervals: number[] = [];
    for (let i = 1; i < ts.length; i++) {
      intervals.push(Math.abs(ts[i] - ts[i - 1]));
    }

    window.minIntervalMs = Math.min(...intervals);
    window.maxIntervalMs = Math.max(...intervals);
    window.avgIntervalMs = intervals.reduce((a, b) => a + b, 0) / intervals.length;
  }

  private calcEntropy(timestamps: number[]): number {
    if (timestamps.length < 2) return 0;

    const intervals = timestamps
      .slice(1)
      .map((t, i) => Math.abs(t - timestamps[i]));

    const total = intervals.reduce((a, b) => a + b, 0);
    if (total === 0) return 0;

    const probabilities = intervals.map((v) => v / total);
    const entropy = -probabilities.reduce((acc, p) => {
      return p > 0 ? acc + p * Math.log2(p) : acc;
    }, 0);

    // Normalize by max possible entropy (log2 of n)
    const maxEntropy = Math.log2(intervals.length);
    return maxEntropy > 0 ? entropy / maxEntropy : 0;
  }

  private calcDriftScore(window: TemporalWindow): number {
    if (window.avgIntervalMs === 0) return 0;
    const range = window.maxIntervalMs - window.minIntervalMs;
    // Coefficient of variation proxy: range / mean
    return Math.min(range / window.avgIntervalMs / 10, 1);
  }

  private calcReplayConfidence(existing: number[], incoming: number): number {
    const closest = existing.reduce((best, t) =>
      Math.abs(t - incoming) < Math.abs(best - incoming) ? t : best,
    );
    const delta = Math.abs(closest - incoming);
    // The closer to 0ms, the higher the confidence (1.0 = identical timestamp)
    return Math.max(0, 1 - delta / this.config.replayWindowMs);
  }

  private buildResult(
    isAnomaly: boolean,
    anomalyType: TemporalAnomalyType | null,
    confidence: number,
    driftScore: number,
    replayProbability: number,
    burstScore: number,
    details: string,
  ): TemporalAnomalyResult {
    return {
      isAnomaly,
      anomalyType,
      confidence: parseFloat(confidence.toFixed(4)),
      driftScore: parseFloat(driftScore.toFixed(4)),
      replayProbability: parseFloat(replayProbability.toFixed(4)),
      burstScore: parseFloat(burstScore.toFixed(4)),
      details,
    };
  }
}
