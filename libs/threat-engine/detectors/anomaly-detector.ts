/**
 * ASF — Adaptive Shield Firewall
 * Anomaly Detector: Statistical deviation analysis using entropy variance,
 * z-score modeling, and adaptive baseline calibration for behavioral anomaly detection.
 */

import { RequestPattern } from '../models/request-pattern';

export interface AnomalySignal {
  type: AnomalySignalType;
  score: number;        // 0–1 normalized deviation
  zscore: number;       // raw standard score
  baseline: number;
  observed: number;
  description: string;
}

export type AnomalySignalType =
  | 'REQUEST_RATE_SPIKE'
  | 'PAYLOAD_SIZE_ANOMALY'
  | 'ENDPOINT_ENTROPY_DRIFT'
  | 'HEADER_ENTROPY_ANOMALY'
  | 'SESSION_DURATION_ANOMALY'
  | 'RESPONSE_TIME_ANOMALY'
  | 'ERROR_RATE_SPIKE'
  | 'GEOGRAPHIC_DRIFT';

export interface AnomalyDetectionResult {
  isAnomaly: boolean;
  overallScore: number;      // weighted composite 0–1
  signals: AnomalySignal[];
  deviationClass: DeviationClass;
  adaptiveThreshold: number;
  details: string;
}

export type DeviationClass = 'NORMAL' | 'SUSPICIOUS' | 'ANOMALOUS' | 'CRITICAL';

export interface AnomalyDetectorConfig {
  windowSize: number;              // number of samples for baseline
  zscoreThreshold: number;         // z-score beyond which is anomalous
  adaptiveDecay: number;           // EMA decay for rolling baseline (0–1)
  minSamplesForDetection: number;  // min samples before activating
  signalWeights: Partial<Record<AnomalySignalType, number>>;
}

const DEFAULT_CONFIG: AnomalyDetectorConfig = {
  windowSize: 100,
  zscoreThreshold: 2.5,
  adaptiveDecay: 0.05,
  minSamplesForDetection: 10,
  signalWeights: {
    REQUEST_RATE_SPIKE: 0.25,
    PAYLOAD_SIZE_ANOMALY: 0.10,
    ENDPOINT_ENTROPY_DRIFT: 0.20,
    HEADER_ENTROPY_ANOMALY: 0.15,
    SESSION_DURATION_ANOMALY: 0.10,
    ERROR_RATE_SPIKE: 0.20,
  },
};

// Exponential Moving Average state
interface EmaState {
  mean: number;
  variance: number;
  count: number;
}

export class AnomalyDetector {
  private readonly config: AnomalyDetectorConfig;
  // key: `${userId}:${signal}` → EMA state
  private readonly baselines: Map<string, EmaState> = new Map();

  constructor(config: Partial<AnomalyDetectorConfig> = {}) {
    this.config = {
      ...DEFAULT_CONFIG,
      ...config,
      signalWeights: { ...DEFAULT_CONFIG.signalWeights, ...config.signalWeights },
    };
  }

  /**
   * Analyze a request pattern for statistical anomalies.
   */
  public analyze(pattern: RequestPattern): AnomalyDetectionResult {
    const signals: AnomalySignal[] = [];

    // Request rate signal
    const rateSignal = this.evaluateSignal(
      pattern.userId,
      'REQUEST_RATE_SPIKE',
      pattern.requestsPerMinute,
    );
    if (rateSignal) signals.push(rateSignal);

    // Payload size signal
    const payloadSignal = this.evaluateSignal(
      pattern.userId,
      'PAYLOAD_SIZE_ANOMALY',
      pattern.avgPayloadBytes,
    );
    if (payloadSignal) signals.push(payloadSignal);

    // Endpoint entropy signal
    const endpointEntropySignal = this.evaluateSignal(
      pattern.userId,
      'ENDPOINT_ENTROPY_DRIFT',
      pattern.endpointEntropyScore,
    );
    if (endpointEntropySignal) signals.push(endpointEntropySignal);

    // Header entropy signal
    const headerEntropySignal = this.evaluateSignal(
      pattern.userId,
      'HEADER_ENTROPY_ANOMALY',
      pattern.headerEntropyScore,
    );
    if (headerEntropySignal) signals.push(headerEntropySignal);

    // Error rate signal
    const errorRateSignal = this.evaluateSignal(
      pattern.userId,
      'ERROR_RATE_SPIKE',
      pattern.errorRate,
    );
    if (errorRateSignal) signals.push(errorRateSignal);

    // Session duration signal
    if (pattern.sessionDurationMs !== undefined) {
      const sessionSignal = this.evaluateSignal(
        pattern.userId,
        'SESSION_DURATION_ANOMALY',
        pattern.sessionDurationMs,
      );
      if (sessionSignal) signals.push(sessionSignal);
    }

    // Composite score
    const overallScore = this.computeCompositeScore(signals);
    const deviationClass = this.classify(overallScore);
    const adaptiveThreshold = this.getAdaptiveThreshold(pattern.userId);

    return {
      isAnomaly: overallScore > adaptiveThreshold,
      overallScore: parseFloat(overallScore.toFixed(4)),
      signals,
      deviationClass,
      adaptiveThreshold: parseFloat(adaptiveThreshold.toFixed(4)),
      details: signals.length > 0
        ? `${signals.length} anomaly signal(s) detected: ${signals.map((s) => s.type).join(', ')}`
        : 'Behavioral profile within expected distribution',
    };
  }

  /**
   * Force-update the baseline for a user+signal with an observed value.
   * Useful for pre-warming the baseline from historical data.
   */
  public updateBaseline(
    userId: string,
    signal: AnomalySignalType,
    value: number,
  ): void {
    const key = `${userId}:${signal}`;
    this.updateEma(key, value);
  }

  /**
   * Reset baselines for a specific user.
   */
  public resetUser(userId: string): void {
    for (const key of this.baselines.keys()) {
      if (key.startsWith(`${userId}:`)) this.baselines.delete(key);
    }
  }

  /**
   * Return baseline EMA state for inspection/debugging.
   */
  public getBaseline(userId: string, signal: AnomalySignalType): EmaState | undefined {
    return this.baselines.get(`${userId}:${signal}`);
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private evaluateSignal(
    userId: string,
    type: AnomalySignalType,
    value: number,
  ): AnomalySignal | null {
    const key = `${userId}:${type}`;

    // Update baseline with this observation
    const state = this.updateEma(key, value);

    if (state.count < this.config.minSamplesForDetection) return null;

    const stdDev = Math.sqrt(state.variance);
    if (stdDev === 0) return null;

    const zscore = (value - state.mean) / stdDev;
    const abszcore = Math.abs(zscore);

    if (abszcore < this.config.zscoreThreshold) return null;

    // Normalize to 0–1
    const score = Math.min(abszcore / (this.config.zscoreThreshold * 2), 1);

    return {
      type,
      score: parseFloat(score.toFixed(4)),
      zscore: parseFloat(zscore.toFixed(4)),
      baseline: parseFloat(state.mean.toFixed(4)),
      observed: value,
      description: `${type}: observed=${value.toFixed(2)}, baseline=${state.mean.toFixed(2)}, z=${zscore.toFixed(2)}`,
    };
  }

  private updateEma(key: string, value: number): EmaState {
    const state = this.baselines.get(key) ?? { mean: value, variance: 0, count: 0 };
    const alpha = this.config.adaptiveDecay;

    const prevMean = state.mean;
    state.mean = state.count === 0 ? value : (1 - alpha) * state.mean + alpha * value;
    state.variance =
      state.count === 0
        ? 0
        : (1 - alpha) * (state.variance + alpha * Math.pow(value - prevMean, 2));
    state.count++;

    this.baselines.set(key, state);
    return state;
  }

  private computeCompositeScore(signals: AnomalySignal[]): number {
    if (signals.length === 0) return 0;

    const weights = this.config.signalWeights;
    let totalWeight = 0;
    let weightedSum = 0;

    for (const signal of signals) {
      const w = weights[signal.type] ?? 0.1;
      weightedSum += signal.score * w;
      totalWeight += w;
    }

    return totalWeight > 0 ? weightedSum / totalWeight : 0;
  }

  private classify(score: number): DeviationClass {
    if (score < 0.3) return 'NORMAL';
    if (score < 0.6) return 'SUSPICIOUS';
    if (score < 0.85) return 'ANOMALOUS';
    return 'CRITICAL';
  }

  private getAdaptiveThreshold(userId: string): number {
    // Adaptive threshold: can be user-specific in future; currently global
    // Future: lower threshold for high-value users, raise for new users
    return 0.4;
  }
}
