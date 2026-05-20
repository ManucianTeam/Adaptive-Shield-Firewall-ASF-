/**
 * ASF — Adaptive Shield Firewall
 * AI Score: Entropy-based behavioral classification engine combining
 * multi-signal probabilistic inference for bot likelihood estimation,
 * behavioral authenticity scoring, and adaptive threat classification.
 */

import { RequestPattern } from '../models/request-pattern';
import { SessionModel } from '../models/session-model';

export type ThreatClass =
  | 'BENIGN'
  | 'SUSPICIOUS'
  | 'BOT_LIKELY'
  | 'BOT_CONFIRMED'
  | 'COORDINATED_ATTACK'
  | 'ADVANCED_PERSISTENT_THREAT';

export interface AiScoreInput {
  pattern: RequestPattern;
  session: SessionModel;
  externalSignals?: ExternalThreatSignal[];
}

export interface ExternalThreatSignal {
  source: string;
  signalType: string;
  score: number;        // 0–1
  confidence: number;   // 0–1
  timestampMs: number;
}

export interface AiScoreResult {
  threatClass: ThreatClass;
  botScore: number;              // 0–1
  authenticityScore: number;     // 0–1 (inverse of bot)
  entropyVarianceScore: number;  // 0–1
  behavioralCoherence: number;   // 0–1
  featureVector: FeatureVector;
  classificationConfidence: number; // 0–1
  details: string;
}

export interface FeatureVector {
  requestRateNorm: number;
  intervalCvNorm: number;
  endpointEntropyNorm: number;
  headerEntropyNorm: number;
  errorRateNorm: number;
  contentRepetitionNorm: number;
  payloadVarianceNorm: number;
  sessionAgeNorm: number;
  geoRiskNorm: number;
  deviceTrustNorm: number;
}

// Sigmoid activation for probability normalization
function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

// Weighted dot product
function dot(vec: number[], weights: number[]): number {
  return vec.reduce((acc, v, i) => acc + v * (weights[i] ?? 0), 0);
}

/**
 * Feature extraction weights (tuned for behavioral bot detection)
 * These represent a learned weight vector — in production, these would
 * be loaded from a model artifact and updated via online learning.
 */
const BOT_FEATURE_WEIGHTS = [
  -1.2,  // requestRateNorm (high rate → bot)
  -1.5,  // intervalCvNorm (very low CV = too regular = bot; high CV = burst)
  -0.8,  // endpointEntropyNorm (low entropy = repetitive = bot)
  -0.6,  // headerEntropyNorm
  -0.5,  // errorRateNorm (high error = probing = bot)
  -1.0,  // contentRepetitionNorm
  -0.4,  // payloadVarianceNorm
   0.7,  // sessionAgeNorm (older sessions = less bot-like)
   0.5,  // geoRiskNorm (high geo risk = more likely bot)
   0.6,  // deviceTrustNorm (trusted device = less bot)
];

const AUTHENTICITY_BIAS = 0.5;

export class AiScore {
  private readonly botWeights: number[];
  private readonly authenticityBias: number;

  constructor(
    weights: number[] = BOT_FEATURE_WEIGHTS,
    bias: number = AUTHENTICITY_BIAS,
  ) {
    this.botWeights = weights;
    this.authenticityBias = bias;
  }

  /**
   * Compute the AI threat classification for a given request context.
   */
  public score(input: AiScoreInput): AiScoreResult {
    const { pattern, session, externalSignals = [] } = input;

    // Extract normalized feature vector
    const featureVector = this.extractFeatures(pattern, session);
    const featureArray = Object.values(featureVector);

    // Raw logit from feature dot product
    const logit = dot(featureArray, this.botWeights) + this.authenticityBias;

    // Bot probability via sigmoid
    let botScore = sigmoid(logit);

    // Blend external signals if provided
    if (externalSignals.length > 0) {
      const extAvg = this.blendExternalSignals(externalSignals);
      botScore = botScore * 0.7 + extAvg * 0.3;
    }

    botScore = Math.max(0, Math.min(1, botScore));

    const authenticityScore = 1 - botScore;
    const entropyVarianceScore = this.calcEntropyVariance(pattern);
    const behavioralCoherence = this.calcBehavioralCoherence(pattern, session);
    const threatClass = this.classify(botScore, entropyVarianceScore, behavioralCoherence);
    const classificationConfidence = this.calcConfidence(botScore, entropyVarianceScore);

    return {
      threatClass,
      botScore: parseFloat(botScore.toFixed(4)),
      authenticityScore: parseFloat(authenticityScore.toFixed(4)),
      entropyVarianceScore: parseFloat(entropyVarianceScore.toFixed(4)),
      behavioralCoherence: parseFloat(behavioralCoherence.toFixed(4)),
      featureVector,
      classificationConfidence: parseFloat(classificationConfidence.toFixed(4)),
      details: this.buildDetails(threatClass, botScore, featureVector),
    };
  }

  /**
   * Batch score multiple inputs (for bulk analysis pipelines).
   */
  public scoreBatch(inputs: AiScoreInput[]): AiScoreResult[] {
    return inputs.map((input) => this.score(input));
  }

  /**
   * Update bot detection weights (online learning hook).
   * In production this would integrate with a model store.
   */
  public updateWeights(newWeights: number[]): void {
    if (newWeights.length !== this.botWeights.length) {
      throw new Error(
        `Weight vector length mismatch: expected ${this.botWeights.length}, got ${newWeights.length}`,
      );
    }
    newWeights.forEach((w, i) => (this.botWeights[i] = w));
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private extractFeatures(pattern: RequestPattern, session: SessionModel): FeatureVector {
    // Normalize each feature to [0, 1] range

    // Request rate: normalize against 600 req/min as ceiling
    const requestRateNorm = Math.min(pattern.requestsPerMinute / 600, 1);

    // Interval CV: 0 = perfectly uniform (bot), 1 = highly irregular (human or burst)
    const cv = pattern.requestIntervalCv ?? 0.5;
    const intervalCvNorm = Math.abs(cv - 0.5) / 0.5; // distance from "normal" human rhythm

    const endpointEntropyNorm = pattern.endpointEntropyScore;
    const headerEntropyNorm = pattern.headerEntropyScore;
    const errorRateNorm = pattern.errorRate;
    const contentRepetitionNorm = pattern.contentRepetitionScore;

    // Payload variance: normalized against 10KB stddev ceiling
    const payloadRange = pattern.maxPayloadBytes - pattern.minPayloadBytes;
    const payloadVarianceNorm = Math.min(payloadRange / 10_240, 1);

    // Session age: longer sessions = more human-like (normalize against 1 hour)
    const sessionAge = session.lastActivityAt
      ? session.lastActivityAt - session.createdAt
      : 0;
    const sessionAgeNorm = Math.min(sessionAge / 3_600_000, 1);

    // Geo risk: derived from threat indicators
    const indicators = session.threatIndicators;
    const geoRiskNorm = indicators
      ? (indicators.torDetected ? 0.9 :
         indicators.knownMaliciousIp ? 0.95 :
         indicators.vpnDetected ? 0.4 :
         indicators.datacenterIp ? 0.3 : 0)
      : 0;

    // Device trust: inverse of spoofing likelihood
    const deviceTrustNorm = indicators
      ? (indicators.deviceSpoofingLikely ? 0.1 : 0.9)
      : 0.5;

    return {
      requestRateNorm: parseFloat(requestRateNorm.toFixed(4)),
      intervalCvNorm: parseFloat(intervalCvNorm.toFixed(4)),
      endpointEntropyNorm: parseFloat(endpointEntropyNorm.toFixed(4)),
      headerEntropyNorm: parseFloat(headerEntropyNorm.toFixed(4)),
      errorRateNorm: parseFloat(errorRateNorm.toFixed(4)),
      contentRepetitionNorm: parseFloat(contentRepetitionNorm.toFixed(4)),
      payloadVarianceNorm: parseFloat(payloadVarianceNorm.toFixed(4)),
      sessionAgeNorm: parseFloat(sessionAgeNorm.toFixed(4)),
      geoRiskNorm: parseFloat(geoRiskNorm.toFixed(4)),
      deviceTrustNorm: parseFloat(deviceTrustNorm.toFixed(4)),
    };
  }

  private calcEntropyVariance(pattern: RequestPattern): number {
    // Variance between endpoint and header entropy signals
    const diff = Math.abs(pattern.endpointEntropyScore - pattern.headerEntropyScore);
    return Math.min(diff * 2, 1); // high variance = inconsistent behavior
  }

  private calcBehavioralCoherence(pattern: RequestPattern, session: SessionModel): number {
    // Coherence: consistency between session age, request count, and rate
    const expectedRequests = (pattern.sessionDurationMs ?? 0) / 60_000 * (session.avgRequestsPerMinute ?? 10);
    if (expectedRequests === 0) return 0.5;

    const coherence =
      1 - Math.min(Math.abs(pattern.requestCount - expectedRequests) / expectedRequests, 1);
    return Math.max(0, coherence);
  }

  private classify(
    botScore: number,
    entropyVariance: number,
    coherence: number,
  ): ThreatClass {
    if (botScore > 0.92 && entropyVariance > 0.7) return 'COORDINATED_ATTACK';
    if (botScore > 0.85) return 'BOT_CONFIRMED';
    if (botScore > 0.65) return 'BOT_LIKELY';
    if (botScore > 0.45 || entropyVariance > 0.8) return 'SUSPICIOUS';
    if (botScore < 0.2 && coherence > 0.7) return 'BENIGN';
    return 'SUSPICIOUS';
  }

  private calcConfidence(botScore: number, entropyVariance: number): number {
    // Confidence is high when score is far from the 0.5 boundary
    const distFromBoundary = Math.abs(botScore - 0.5) * 2;
    return Math.min(distFromBoundary * 0.8 + entropyVariance * 0.2, 1);
  }

  private blendExternalSignals(signals: ExternalThreatSignal[]): number {
    const totalWeight = signals.reduce((a, s) => a + s.confidence, 0);
    if (totalWeight === 0) return 0;
    return signals.reduce((acc, s) => acc + s.score * s.confidence, 0) / totalWeight;
  }

  private buildDetails(
    threatClass: ThreatClass,
    botScore: number,
    fv: FeatureVector,
  ): string {
    const dominant = Object.entries(fv)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 3)
      .map(([k, v]) => `${k}=${v.toFixed(2)}`)
      .join(', ');

    return `[${threatClass}] botScore=${botScore.toFixed(3)}, top features: ${dominant}`;
  }
}
