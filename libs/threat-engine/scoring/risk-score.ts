/**
 * ASF — Adaptive Shield Firewall
 * Risk Score: Unified adaptive risk scoring engine implementing the ASF formula:
 * RiskScore = (BotBehaviorCoefficient × 0.2) + (TrafficAnomalyIndex × 0.3)
 *           + (ConcurrencyConflictProbability × 0.3) + (BehavioralDeviationScore × 0.2)
 *
 * Supports dynamic threshold recalibration, enforcement tier mapping,
 * and risk score history tracking per entity.
 */

import { AiScoreResult, ThreatClass } from './ai-score';
import { AnomalyDetectionResult, DeviationClass } from '../detectors/anomaly-detector';
import { BruteForceResult } from '../detectors/brute-force-detector';
import { RaceDetectionResult } from '../detectors/race-detector';
import { SpamDetectionResult } from '../detectors/spam-detector';

export type EnforcementTier =
  | 'PASSIVE_MONITOR'
  | 'SOFT_CHALLENGE'
  | 'RATE_LIMIT'
  | 'HARD_CHALLENGE'
  | 'THROTTLE'
  | 'BLOCK'
  | 'IMMEDIATE_TERMINATE';

export interface RiskScoreInput {
  userId: string;
  sessionId?: string;

  // Component scores — all optional; missing = 0 contribution
  aiScore?: AiScoreResult;
  anomalyResult?: AnomalyDetectionResult;
  bruteForceResult?: BruteForceResult;
  raceResult?: RaceDetectionResult;
  spamResult?: SpamDetectionResult;

  // Override direct component values (bypasses detector results)
  botBehaviorCoefficient?: number;       // 0–1
  trafficAnomalyIndex?: number;          // 0–1
  concurrencyConflictProbability?: number; // 0–1
  behavioralDeviationScore?: number;     // 0–1
}

export interface RiskScoreResult {
  finalScore: number;               // 0–1 composite
  enforcementTier: EnforcementTier;
  components: RiskComponents;
  breakdown: RiskBreakdown;
  isHighRisk: boolean;
  requiresAction: boolean;
  adaptiveThreshold: number;
  details: string;
  computedAt: number;
}

export interface RiskComponents {
  botBehaviorCoefficient: number;
  trafficAnomalyIndex: number;
  concurrencyConflictProbability: number;
  behavioralDeviationScore: number;
}

export interface RiskBreakdown {
  botContribution: number;        // weighted
  anomalyContribution: number;
  concurrencyContribution: number;
  behaviorContribution: number;
  bruteForceBoost: number;
  spamBoost: number;
}

export interface RiskScoreConfig {
  weights: {
    botBehavior: number;
    trafficAnomaly: number;
    concurrencyConflict: number;
    behavioralDeviation: number;
  };
  enforcementThresholds: Record<EnforcementTier, number>;
  adaptiveDecay: number;         // EMA decay for per-user adaptive threshold
  historyLength: number;
  bruteForceBoostAmount: number;
  spamBoostAmount: number;
}

const DEFAULT_CONFIG: RiskScoreConfig = {
  weights: {
    botBehavior: 0.2,
    trafficAnomaly: 0.3,
    concurrencyConflict: 0.3,
    behavioralDeviation: 0.2,
  },
  enforcementThresholds: {
    PASSIVE_MONITOR: 0.0,
    SOFT_CHALLENGE: 0.25,
    RATE_LIMIT: 0.40,
    HARD_CHALLENGE: 0.55,
    THROTTLE: 0.65,
    BLOCK: 0.78,
    IMMEDIATE_TERMINATE: 0.92,
  },
  adaptiveDecay: 0.1,
  historyLength: 100,
  bruteForceBoostAmount: 0.15,
  spamBoostAmount: 0.10,
};

// Per-user adaptive threshold state
interface AdaptiveState {
  emaScore: number;
  count: number;
  history: number[];
}

export class RiskScore {
  private readonly config: RiskScoreConfig;
  private readonly adaptiveStates: Map<string, AdaptiveState> = new Map();

  constructor(config: Partial<RiskScoreConfig> = {}) {
    this.config = {
      ...DEFAULT_CONFIG,
      ...config,
      weights: { ...DEFAULT_CONFIG.weights, ...config.weights },
      enforcementThresholds: {
        ...DEFAULT_CONFIG.enforcementThresholds,
        ...config.enforcementThresholds,
      },
    };
  }

  /**
   * Compute the unified ASF risk score from all available detector signals.
   */
  public compute(input: RiskScoreInput): RiskScoreResult {
    const components = this.resolveComponents(input);
    const breakdown = this.computeBreakdown(components, input);

    // Core ASF formula
    const { weights } = this.config;
    let finalScore =
      components.botBehaviorCoefficient * weights.botBehavior +
      components.trafficAnomalyIndex * weights.trafficAnomaly +
      components.concurrencyConflictProbability * weights.concurrencyConflict +
      components.behavioralDeviationScore * weights.behavioralDeviation;

    // Apply boost factors
    finalScore = Math.min(
      finalScore + breakdown.bruteForceBoost + breakdown.spamBoost,
      1,
    );

    finalScore = parseFloat(finalScore.toFixed(4));

    // Update adaptive state
    const adaptiveThreshold = this.updateAdaptive(input.userId, finalScore);

    const enforcementTier = this.mapToTier(finalScore);
    const isHighRisk = finalScore >= 0.65;
    const requiresAction = enforcementTier !== 'PASSIVE_MONITOR';

    return {
      finalScore,
      enforcementTier,
      components,
      breakdown,
      isHighRisk,
      requiresAction,
      adaptiveThreshold: parseFloat(adaptiveThreshold.toFixed(4)),
      details: this.buildDetails(finalScore, components, enforcementTier),
      computedAt: Date.now(),
    };
  }

  /**
   * Get the risk score history for a user.
   */
  public getHistory(userId: string): number[] {
    return [...(this.adaptiveStates.get(userId)?.history ?? [])];
  }

  /**
   * Get adaptive EMA baseline for a user.
   */
  public getAdaptiveBaseline(userId: string): number {
    return this.adaptiveStates.get(userId)?.emaScore ?? 0;
  }

  /**
   * Reset risk state for a user (e.g. after manual review clearance).
   */
  public resetUser(userId: string): void {
    this.adaptiveStates.delete(userId);
  }

  /**
   * Map a raw score to an enforcement tier label.
   */
  public mapToTier(score: number): EnforcementTier {
    const tiers = this.config.enforcementThresholds;
    const ordered: EnforcementTier[] = [
      'IMMEDIATE_TERMINATE',
      'BLOCK',
      'THROTTLE',
      'HARD_CHALLENGE',
      'RATE_LIMIT',
      'SOFT_CHALLENGE',
      'PASSIVE_MONITOR',
    ];

    for (const tier of ordered) {
      if (score >= tiers[tier]) return tier;
    }

    return 'PASSIVE_MONITOR';
  }

  /**
   * Batch compute risk scores (useful for bulk session re-evaluation).
   */
  public computeBatch(inputs: RiskScoreInput[]): RiskScoreResult[] {
    return inputs.map((i) => this.compute(i));
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private resolveComponents(input: RiskScoreInput): RiskComponents {
    // Direct overrides take priority; otherwise derive from detector results
    const botBehaviorCoefficient =
      input.botBehaviorCoefficient ??
      this.deriveBotScore(input.aiScore) ??
      0;

    const trafficAnomalyIndex =
      input.trafficAnomalyIndex ??
      this.deriveAnomalyIndex(input.anomalyResult) ??
      0;

    const concurrencyConflictProbability =
      input.concurrencyConflictProbability ??
      this.deriveConcurrencyScore(input.raceResult) ??
      0;

    const behavioralDeviationScore =
      input.behavioralDeviationScore ??
      this.deriveBehaviorScore(input.aiScore, input.anomalyResult) ??
      0;

    return {
      botBehaviorCoefficient: this.clamp(botBehaviorCoefficient),
      trafficAnomalyIndex: this.clamp(trafficAnomalyIndex),
      concurrencyConflictProbability: this.clamp(concurrencyConflictProbability),
      behavioralDeviationScore: this.clamp(behavioralDeviationScore),
    };
  }

  private computeBreakdown(
    components: RiskComponents,
    input: RiskScoreInput,
  ): RiskBreakdown {
    const { weights } = this.config;

    const bruteForceBoost =
      input.bruteForceResult?.isAttack
        ? this.config.bruteForceBoostAmount * input.bruteForceResult.riskScore
        : 0;

    const spamBoost =
      input.spamResult?.isSpam
        ? this.config.spamBoostAmount * input.spamResult.spamScore
        : 0;

    return {
      botContribution: parseFloat((components.botBehaviorCoefficient * weights.botBehavior).toFixed(4)),
      anomalyContribution: parseFloat((components.trafficAnomalyIndex * weights.trafficAnomaly).toFixed(4)),
      concurrencyContribution: parseFloat((components.concurrencyConflictProbability * weights.concurrencyConflict).toFixed(4)),
      behaviorContribution: parseFloat((components.behavioralDeviationScore * weights.behavioralDeviation).toFixed(4)),
      bruteForceBoost: parseFloat(bruteForceBoost.toFixed(4)),
      spamBoost: parseFloat(spamBoost.toFixed(4)),
    };
  }

  private deriveBotScore(aiScore?: AiScoreResult): number | undefined {
    if (!aiScore) return undefined;
    return aiScore.botScore;
  }

  private deriveAnomalyIndex(anomaly?: AnomalyDetectionResult): number | undefined {
    if (!anomaly) return undefined;
    return anomaly.overallScore;
  }

  private deriveConcurrencyScore(race?: RaceDetectionResult): number | undefined {
    if (!race) return undefined;
    return race.isRaceCondition ? race.confidence : race.collisionProbability;
  }

  private deriveBehaviorScore(
    aiScore?: AiScoreResult,
    anomaly?: AnomalyDetectionResult,
  ): number | undefined {
    if (!aiScore && !anomaly) return undefined;
    const a = aiScore ? 1 - aiScore.behavioralCoherence : 0;
    const b = anomaly ? anomaly.overallScore : 0;
    return (a + b) / (aiScore && anomaly ? 2 : 1);
  }

  private updateAdaptive(userId: string, score: number): number {
    let state = this.adaptiveStates.get(userId);

    if (!state) {
      state = { emaScore: score, count: 1, history: [score] };
      this.adaptiveStates.set(userId, state);
      return score;
    }

    const alpha = this.config.adaptiveDecay;
    state.emaScore = (1 - alpha) * state.emaScore + alpha * score;
    state.count++;
    state.history.push(score);

    if (state.history.length > this.config.historyLength) state.history.shift();

    // Adaptive threshold: user's rolling average + 1.5 stddev
    const mean = state.history.reduce((a, b) => a + b, 0) / state.history.length;
    const variance =
      state.history.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) /
      state.history.length;
    const stdDev = Math.sqrt(variance);

    return Math.min(mean + 1.5 * stdDev, 1);
  }

  private clamp(v: number): number {
    return Math.max(0, Math.min(1, v));
  }

  private buildDetails(
    score: number,
    components: RiskComponents,
    tier: EnforcementTier,
  ): string {
    return (
      `RiskScore=${score.toFixed(3)} → ${tier} | ` +
      `bot=${components.botBehaviorCoefficient.toFixed(2)} ` +
      `anomaly=${components.trafficAnomalyIndex.toFixed(2)} ` +
      `concurrency=${components.concurrencyConflictProbability.toFixed(2)} ` +
      `deviation=${components.behavioralDeviationScore.toFixed(2)}`
    );
  }
}
