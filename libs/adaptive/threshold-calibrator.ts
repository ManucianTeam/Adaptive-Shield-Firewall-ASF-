/**
 * ASF — Adaptive Shield Firewall
 * Adaptive Threshold Calibrator: Continuously recalibrates detection thresholds
 * based on behavioral drift, traffic volume, and false-positive feedback signals.
 *
 * Prevents threshold stagnation in shifting traffic environments by
 * maintaining per-detector EMA baselines and adjusting sensitivity dynamically.
 */

import { ema, welford, clamp, CircularBuffer } from '../shared/utils';

// ── Types ─────────────────────────────────────────────────────────────────────

export type DetectorName =
  | 'anomaly'
  | 'behavior'
  | 'brute_force'
  | 'race'
  | 'spam'
  | 'temporal'
  | 'ai_score';

export interface ThresholdState {
  detector: DetectorName;
  currentThreshold: number;     // active threshold [0,1]
  baselineThreshold: number;    // initial/default threshold
  emaScore: number;             // rolling average of scores seen
  stdDev: number;
  sampleCount: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  lastCalibratedAt: number;
  adjustmentCount: number;
}

export interface CalibrationFeedback {
  detector: DetectorName;
  score: number;
  wasTruePositive: boolean;   // was this a real threat?
  timestampMs?: number;
}

export interface CalibrationResult {
  detector: DetectorName;
  previousThreshold: number;
  newThreshold: number;
  adjustment: number;          // positive = tightened (more sensitive), negative = loosened
  reason: string;
}

export interface CalibratorConfig {
  emaAlpha: number;
  minThreshold: number;
  maxThreshold: number;
  falsePositivePenalty: number;   // how much to loosen on FP
  falseNegativeBoost: number;     // how much to tighten on FN
  calibrationIntervalMs: number;
  minSamplesBeforeAdjust: number;
}

const DEFAULT_THRESHOLDS: Record<DetectorName, number> = {
  anomaly: 0.40,
  behavior: 0.45,
  brute_force: 0.30,
  race: 0.35,
  spam: 0.40,
  temporal: 0.60,
  ai_score: 0.55,
};

const DEFAULT_CONFIG: CalibratorConfig = {
  emaAlpha: 0.05,
  minThreshold: 0.15,
  maxThreshold: 0.90,
  falsePositivePenalty: 0.03,
  falseNegativeBoost: 0.05,
  calibrationIntervalMs: 300_000,   // recalibrate every 5 minutes
  minSamplesBeforeAdjust: 20,
};

// ── Calibrator ────────────────────────────────────────────────────────────────

export class AdaptiveThresholdCalibrator {
  private readonly config: CalibratorConfig;
  private readonly states: Map<DetectorName, ThresholdState> = new Map();
  private readonly scoreBuffers: Map<DetectorName, CircularBuffer<number>> = new Map();
  private readonly feedbackBuffers: Map<DetectorName, CalibrationFeedback[]> = new Map();
  private lastCalibration: number = Date.now();

  constructor(config: Partial<CalibratorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.initStates();
  }

  /**
   * Record an observed score from a detector.
   * Automatically triggers recalibration if interval has elapsed.
   */
  public observe(detector: DetectorName, score: number): void {
    const buf = this.scoreBuffers.get(detector)!;
    buf.push(score);

    const state = this.states.get(detector)!;
    state.emaScore = ema(state.emaScore, score, this.config.emaAlpha);
    state.sampleCount++;

    const { stdDev } = welford(buf.toArray());
    state.stdDev = stdDev;

    if (Date.now() - this.lastCalibration > this.config.calibrationIntervalMs) {
      this.calibrateAll();
    }
  }

  /**
   * Provide feedback on whether a detection was correct.
   * Used to drive threshold sensitivity adjustments.
   */
  public feedback(fb: CalibrationFeedback): void {
    if (!this.feedbackBuffers.has(fb.detector)) {
      this.feedbackBuffers.set(fb.detector, []);
    }
    const buf = this.feedbackBuffers.get(fb.detector)!;
    buf.push({ ...fb, timestampMs: fb.timestampMs ?? Date.now() });
    if (buf.length > 500) buf.shift();
  }

  /**
   * Get current threshold for a detector.
   */
  public getThreshold(detector: DetectorName): number {
    return this.states.get(detector)?.currentThreshold ?? DEFAULT_THRESHOLDS[detector];
  }

  /**
   * Get all current threshold states (for dashboard/observability).
   */
  public getAllStates(): ThresholdState[] {
    return [...this.states.values()];
  }

  /**
   * Force immediate calibration of all detectors.
   */
  public calibrateAll(): CalibrationResult[] {
    this.lastCalibration = Date.now();
    return (Object.keys(DEFAULT_THRESHOLDS) as DetectorName[]).map((d) => this.calibrate(d));
  }

  /**
   * Calibrate a single detector.
   */
  public calibrate(detector: DetectorName): CalibrationResult {
    const state = this.states.get(detector)!;

    if (state.sampleCount < this.config.minSamplesBeforeAdjust) {
      return {
        detector,
        previousThreshold: state.currentThreshold,
        newThreshold: state.currentThreshold,
        adjustment: 0,
        reason: `Insufficient samples (${state.sampleCount} < ${this.config.minSamplesBeforeAdjust})`,
      };
    }

    // Compute false positive / negative rates from feedback
    const feedback = this.feedbackBuffers.get(detector) ?? [];
    const recentFeedback = feedback.filter(
      (f) => Date.now() - (f.timestampMs ?? 0) < this.config.calibrationIntervalMs,
    );

    const fps = recentFeedback.filter((f) => !f.wasTruePositive && f.score >= state.currentThreshold).length;
    const fns = recentFeedback.filter((f) => f.wasTruePositive && f.score < state.currentThreshold).length;
    const total = recentFeedback.length;

    const fpRate = total > 0 ? fps / total : 0;
    const fnRate = total > 0 ? fns / total : 0;
    state.falsePositiveRate = fpRate;
    state.falseNegativeRate = fnRate;

    let adjustment = 0;
    let reason = 'Stable — no adjustment needed';

    if (fpRate > 0.15) {
      // Too many false positives → raise threshold (less sensitive)
      adjustment = this.config.falsePositivePenalty * (fpRate / 0.15);
      reason = `High FP rate (${(fpRate * 100).toFixed(1)}%) → threshold raised`;
    } else if (fnRate > 0.10) {
      // Too many misses → lower threshold (more sensitive)
      adjustment = -this.config.falseNegativeBoost * (fnRate / 0.10);
      reason = `High FN rate (${(fnRate * 100).toFixed(1)}%) → threshold lowered`;
    } else if (state.emaScore > state.currentThreshold * 1.3) {
      // Scores drifting well above threshold → environment shifted, loosen
      adjustment = 0.02;
      reason = 'Score drift above threshold — loosening to reduce noise';
    } else if (state.emaScore < state.currentThreshold * 0.5) {
      // Scores very low → safe to tighten
      adjustment = -0.01;
      reason = 'Score baseline low — tightening for early detection';
    }

    const prev = state.currentThreshold;
    state.currentThreshold = clamp(
      state.currentThreshold + adjustment,
      this.config.minThreshold,
      this.config.maxThreshold,
    );
    state.lastCalibratedAt = Date.now();
    state.adjustmentCount++;

    return {
      detector,
      previousThreshold: parseFloat(prev.toFixed(4)),
      newThreshold: parseFloat(state.currentThreshold.toFixed(4)),
      adjustment: parseFloat(adjustment.toFixed(4)),
      reason,
    };
  }

  /**
   * Reset a detector's threshold to its baseline.
   */
  public reset(detector: DetectorName): void {
    const state = this.states.get(detector)!;
    state.currentThreshold = state.baselineThreshold;
    state.sampleCount = 0;
    state.emaScore = state.baselineThreshold;
    this.scoreBuffers.set(detector, new CircularBuffer(500));
    this.feedbackBuffers.set(detector, []);
  }

  // ─── Private ────────────────────────────────────────────────────────────────

  private initStates(): void {
    for (const [det, baseline] of Object.entries(DEFAULT_THRESHOLDS) as [DetectorName, number][]) {
      this.states.set(det, {
        detector: det,
        currentThreshold: baseline,
        baselineThreshold: baseline,
        emaScore: baseline,
        stdDev: 0,
        sampleCount: 0,
        falsePositiveRate: 0,
        falseNegativeRate: 0,
        lastCalibratedAt: Date.now(),
        adjustmentCount: 0,
      });
      this.scoreBuffers.set(det, new CircularBuffer(500));
      this.feedbackBuffers.set(det, []);
    }
  }
}
