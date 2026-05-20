/**
 * ASF — Adaptive Shield Firewall
 * Detection Service: Master orchestrator of the entire ASF threat intelligence pipeline.
 * Coordinates all detectors → AI scoring → risk scoring → enforcement decision
 * in a single unified processing pass per request.
 *
 * Pipeline:
 *   RequestPattern + SessionModel
 *     → AnomalyDetector
 *     → BehaviorDetector
 *     → BruteForceDetector
 *     → RaceDetector
 *     → SpamDetector
 *     → AiScore
 *     → RiskScore
 *     → EnforcementDecision
 */

import { AnomalyDetector, AnomalyDetectionResult } from '../detectors/anomaly-detector';
import { BehaviorDetector, BehaviorDetectionResult } from '../detectors/behavior-detector';
import { BruteForceDetector, BruteForceEvent, BruteForceResult } from '../detectors/brute-force-detector';
import { RaceDetector, RaceEvent, RaceDetectionResult } from '../detectors/race-detector';
import { SpamDetector, SpamEvent, SpamDetectionResult } from '../detectors/spam-detector';
import { AiScore, AiScoreResult, ExternalThreatSignal } from '../scoring/ai-score';
import { RiskScore, RiskScoreResult, EnforcementTier } from '../scoring/risk-score';
import { RequestPattern, buildRequestPattern, RawRequestEvent } from '../models/request-pattern';
import {
  SessionModel,
  createSession,
  updateSession,
  calcSessionTrustScore,
  sessionToAuditString,
} from '../models/session-model';

// ─── Public API Types ─────────────────────────────────────────────────────────

export interface DetectionRequest {
  userId: string;
  sessionId?: string;
  ip: string;
  endpoint: string;
  userAgent?: string;
  timestampMs?: number;
  rawEvents?: RawRequestEvent[];

  // Optional pre-built models (skip construction if provided)
  pattern?: RequestPattern;
  session?: SessionModel;

  // Optional sub-pipeline inputs
  bruteForceEvent?: Omit<BruteForceEvent, 'ip' | 'timestampMs'>;
  raceEvent?: Omit<RaceEvent, 'ip' | 'timestampMs'>;
  spamEvent?: Omit<SpamEvent, 'ip' | 'timestampMs'>;
  externalSignals?: ExternalThreatSignal[];
}

export interface DetectionResult {
  // Final enforcement decision
  decision: EnforcementDecision;

  // Individual detector results
  anomaly: AnomalyDetectionResult | null;
  behavior: BehaviorDetectionResult | null;
  bruteForce: BruteForceResult | null;
  race: RaceDetectionResult | null;
  spam: SpamDetectionResult | null;
  aiScore: AiScoreResult | null;
  riskScore: RiskScoreResult;

  // Context
  pattern: RequestPattern;
  session: SessionModel;

  // Telemetry
  processingTimeMs: number;
  pipelineVersion: string;
  auditTrail: string;
}

export interface EnforcementDecision {
  action: EnforcementTier;
  allow: boolean;
  finalScore: number;
  reasons: string[];
  requiresHumanReview: boolean;
  ttlMs?: number;              // how long to enforce this decision
}

export interface DetectionServiceConfig {
  enableAnomalyDetection: boolean;
  enableBehaviorDetection: boolean;
  enableBruteForceDetection: boolean;
  enableRaceDetection: boolean;
  enableSpamDetection: boolean;
  enableAiScoring: boolean;
  pipelineVersion: string;
  allowedTiers: EnforcementTier[];   // tiers that still allow the request through
  sessionTtlMs: number;
}

export interface ServiceMetrics {
  totalRequests: number;
  totalBlocked: number;
  totalAllowed: number;
  avgProcessingTimeMs: number;
  tierDistribution: Record<EnforcementTier, number>;
  detectorHitRates: Record<string, number>;
  lastEvaluatedAt: number | null;
}

const DEFAULT_CONFIG: DetectionServiceConfig = {
  enableAnomalyDetection: true,
  enableBehaviorDetection: true,
  enableBruteForceDetection: true,
  enableRaceDetection: true,
  enableSpamDetection: true,
  enableAiScoring: true,
  pipelineVersion: '1.0.0',
  allowedTiers: ['PASSIVE_MONITOR', 'SOFT_CHALLENGE', 'RATE_LIMIT'],
  sessionTtlMs: 3_600_000,
};

const PIPELINE_VERSION = '1.0.0';

export class DetectionService {
  private readonly config: DetectionServiceConfig;
  private readonly anomalyDetector: AnomalyDetector;
  private readonly behaviorDetector: BehaviorDetector;
  private readonly bruteForceDetector: BruteForceDetector;
  private readonly raceDetector: RaceDetector;
  private readonly spamDetector: SpamDetector;
  private readonly aiScore: AiScore;
  private readonly riskScore: RiskScore;

  // Session registry (in production: use Redis)
  private readonly sessions: Map<string, SessionModel> = new Map();

  private metrics: ServiceMetrics = {
    totalRequests: 0,
    totalBlocked: 0,
    totalAllowed: 0,
    avgProcessingTimeMs: 0,
    tierDistribution: {
      PASSIVE_MONITOR: 0,
      SOFT_CHALLENGE: 0,
      RATE_LIMIT: 0,
      HARD_CHALLENGE: 0,
      THROTTLE: 0,
      BLOCK: 0,
      IMMEDIATE_TERMINATE: 0,
    },
    detectorHitRates: {
      anomaly: 0,
      behavior: 0,
      bruteForce: 0,
      race: 0,
      spam: 0,
    },
    lastEvaluatedAt: null,
  };
  private processingTimeSamples: number[] = [];
  private detectorHits: Record<string, number> = {
    anomaly: 0, behavior: 0, bruteForce: 0, race: 0, spam: 0,
  };

  constructor(config: Partial<DetectionServiceConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.anomalyDetector = new AnomalyDetector();
    this.behaviorDetector = new BehaviorDetector();
    this.bruteForceDetector = new BruteForceDetector();
    this.raceDetector = new RaceDetector();
    this.spamDetector = new SpamDetector();
    this.aiScore = new AiScore();
    this.riskScore = new RiskScore();
  }

  /**
   * Primary entry point: evaluate a full detection request through the pipeline.
   */
  public async evaluate(req: DetectionRequest): Promise<DetectionResult> {
    const start = Date.now();
    const now = req.timestampMs ?? Date.now();

    this.metrics.totalRequests++;
    this.metrics.lastEvaluatedAt = now;

    // ── Resolve or build pattern + session ───────────────────────────────
    const pattern =
      req.pattern ??
      buildRequestPattern(
        req.userId,
        req.ip,
        req.rawEvents ?? this.syntheticEvents(req),
        req.sessionId,
      );

    const session = this.resolveSession(req, pattern);

    // ── Run detector pipeline ────────────────────────────────────────────
    const anomaly = this.config.enableAnomalyDetection
      ? this.runAnomaly(pattern)
      : null;

    const behavior = this.config.enableBehaviorDetection
      ? this.runBehavior(session, pattern)
      : null;

    const bruteForce =
      this.config.enableBruteForceDetection && req.bruteForceEvent
        ? this.runBruteForce(req)
        : null;

    const race =
      this.config.enableRaceDetection && req.raceEvent
        ? this.runRace(req, session)
        : null;

    const spam =
      this.config.enableSpamDetection
        ? this.runSpam(req, pattern)
        : null;

    // ── AI scoring ───────────────────────────────────────────────────────
    const aiResult = this.config.enableAiScoring
      ? this.aiScore.score({
          pattern,
          session,
          externalSignals: req.externalSignals,
        })
      : null;

    // ── Risk scoring ─────────────────────────────────────────────────────
    const riskResult = this.riskScore.compute({
      userId: req.userId,
      sessionId: req.sessionId,
      aiScore: aiResult ?? undefined,
      anomalyResult: anomaly ?? undefined,
      bruteForceResult: bruteForce ?? undefined,
      raceResult: race ?? undefined,
      spamResult: spam ?? undefined,
    });

    // ── Enforcement decision ─────────────────────────────────────────────
    const decision = this.makeDecision(riskResult, {
      anomaly, behavior, bruteForce, race, spam,
    });

    // ── Update session risk ──────────────────────────────────────────────
    updateSession(session, {
      riskScore: riskResult.finalScore,
      requestIncrement: 1,
    });
    this.sessions.set(session.sessionId, session);

    // ── Telemetry ────────────────────────────────────────────────────────
    const processingTimeMs = Date.now() - start;
    this.recordMetrics(decision, processingTimeMs, { anomaly, behavior, bruteForce, race, spam });

    const auditTrail = this.buildAuditTrail(session, riskResult, decision, processingTimeMs);

    return {
      decision,
      anomaly,
      behavior,
      bruteForce,
      race,
      spam,
      aiScore: aiResult,
      riskScore: riskResult,
      pattern,
      session,
      processingTimeMs,
      pipelineVersion: PIPELINE_VERSION,
      auditTrail,
    };
  }

  /**
   * Get current service metrics snapshot.
   */
  public getMetrics(): ServiceMetrics {
    const total = this.metrics.totalRequests;
    for (const k of Object.keys(this.detectorHits)) {
      this.metrics.detectorHitRates[k] =
        total > 0 ? parseFloat((this.detectorHits[k] / total).toFixed(4)) : 0;
    }
    return { ...this.metrics };
  }

  /**
   * Get or create a session by userId.
   */
  public getSession(sessionId: string): SessionModel | undefined {
    return this.sessions.get(sessionId);
  }

  /**
   * Manually invalidate a session (e.g. on logout or forced termination).
   */
  public invalidateSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    updateSession(session, { status: 'terminated' });
    this.sessions.delete(sessionId);
    return true;
  }

  /**
   * Run periodic maintenance: evict stale detector windows and expired sessions.
   */
  public runMaintenance(): {
    evictedSessions: number;
    evictedBfWindows: number;
    evictedRaceWindows: number;
    evictedSpamWindows: number;
  } {
    const now = Date.now();

    // Evict expired sessions
    let evictedSessions = 0;
    for (const [id, session] of this.sessions.entries()) {
      const lastActivity = session.lastActivityAt ?? session.createdAt;
      if (now - lastActivity > this.config.sessionTtlMs) {
        this.sessions.delete(id);
        evictedSessions++;
      }
    }

    return {
      evictedSessions,
      evictedBfWindows: this.bruteForceDetector.evictStale(),
      evictedRaceWindows: this.raceDetector.evictStale(),
      evictedSpamWindows: this.spamDetector.evictStale(),
    };
  }

  // ─── Private Pipeline Steps ───────────────────────────────────────────────────

  private runAnomaly(pattern: RequestPattern): AnomalyDetectionResult {
    const result = this.anomalyDetector.analyze(pattern);
    if (result.isAnomaly) this.detectorHits.anomaly++;
    return result;
  }

  private runBehavior(
    session: SessionModel,
    pattern: RequestPattern,
  ): BehaviorDetectionResult {
    const result = this.behaviorDetector.analyze(session, pattern);
    if (result.isViolation) this.detectorHits.behavior++;
    return result;
  }

  private runBruteForce(req: DetectionRequest): BruteForceResult {
    const event: BruteForceEvent = {
      ip: req.ip,
      timestampMs: req.timestampMs ?? Date.now(),
      endpoint: req.endpoint,
      ...req.bruteForceEvent!,
    };
    const result = this.bruteForceDetector.record(event);
    if (result.isAttack) this.detectorHits.bruteForce++;
    return result;
  }

  private runRace(req: DetectionRequest, session: SessionModel): RaceDetectionResult {
    const event: RaceEvent = {
      requestId: `req_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      userId: req.userId,
      endpoint: req.endpoint,
      timestampMs: req.timestampMs ?? Date.now(),
      sessionId: session.sessionId,
      ...req.raceEvent!,
    };
    const result = this.raceDetector.recordStart(event);
    if (result.isRaceCondition) this.detectorHits.race++;
    return result;
  }

  private runSpam(req: DetectionRequest, pattern: RequestPattern): SpamDetectionResult {
    const event: SpamEvent = {
      ip: req.ip,
      endpoint: req.endpoint,
      timestampMs: req.timestampMs ?? Date.now(),
      userAgent: req.userAgent ?? pattern.userAgent,
      userId: req.userId,
      ...req.spamEvent,
    };
    const result = this.spamDetector.analyze(event);
    if (result.isSpam) this.detectorHits.spam++;
    return result;
  }

  // ─── Decision Making ──────────────────────────────────────────────────────────

  private makeDecision(
    riskResult: RiskScoreResult,
    detectors: {
      anomaly: AnomalyDetectionResult | null;
      behavior: BehaviorDetectionResult | null;
      bruteForce: BruteForceResult | null;
      race: RaceDetectionResult | null;
      spam: SpamDetectionResult | null;
    },
  ): EnforcementDecision {
    const tier = riskResult.enforcementTier;
    const allow = this.config.allowedTiers.includes(tier);
    const reasons: string[] = [];

    if (detectors.anomaly?.isAnomaly) {
      reasons.push(`Anomaly: ${detectors.anomaly.deviationClass} (score=${detectors.anomaly.overallScore.toFixed(2)})`);
    }
    if (detectors.behavior?.isViolation) {
      reasons.push(`Behavior: ${detectors.behavior.sessionAuthenticity} (violations=${detectors.behavior.violations.length})`);
    }
    if (detectors.bruteForce?.isAttack) {
      reasons.push(`BruteForce: ${detectors.bruteForce.attackType} (${detectors.bruteForce.recommendation})`);
    }
    if (detectors.race?.isRaceCondition) {
      reasons.push(`Race: ${detectors.race.attackType} (confidence=${detectors.race.confidence.toFixed(2)})`);
    }
    if (detectors.spam?.isSpam) {
      reasons.push(`Spam: score=${detectors.spam.spamScore.toFixed(2)}, bot=${detectors.spam.botProbability.toFixed(2)}`);
    }

    const requiresHumanReview =
      tier === 'BLOCK' || tier === 'IMMEDIATE_TERMINATE';

    // TTL for enforcement decision caching
    const ttlMs =
      tier === 'IMMEDIATE_TERMINATE' ? 86_400_000  // 24h
      : tier === 'BLOCK' ? 900_000                 // 15 min
      : tier === 'THROTTLE' ? 300_000              // 5 min
      : 60_000;                                    // 1 min

    return {
      action: tier,
      allow,
      finalScore: riskResult.finalScore,
      reasons,
      requiresHumanReview,
      ttlMs,
    };
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────────

  private resolveSession(req: DetectionRequest, pattern: RequestPattern): SessionModel {
    if (req.session) return req.session;

    const key = req.sessionId ?? `${req.userId}:${req.ip}`;
    let session = this.sessions.get(key);

    if (!session) {
      session = createSession({
        sessionId: key,
        userId: req.userId,
        authMethod: 'jwt',
        userAgent: req.userAgent,
        avgRequestsPerMinute: pattern.requestsPerMinute,
        avgPayloadBytes: pattern.avgPayloadBytes,
      });
      this.sessions.set(key, session);
    }

    return session;
  }

  /**
   * Create minimal synthetic events from a single-request context
   * when no historical events are provided.
   */
  private syntheticEvents(req: DetectionRequest): RawRequestEvent[] {
    return [
      {
        endpoint: req.endpoint,
        timestampMs: req.timestampMs ?? Date.now(),
        userAgent: req.userAgent,
      },
    ];
  }

  private recordMetrics(
    decision: EnforcementDecision,
    processingTimeMs: number,
    detectors: {
      anomaly: AnomalyDetectionResult | null;
      behavior: BehaviorDetectionResult | null;
      bruteForce: BruteForceResult | null;
      race: RaceDetectionResult | null;
      spam: SpamDetectionResult | null;
    },
  ): void {
    if (decision.allow) this.metrics.totalAllowed++;
    else this.metrics.totalBlocked++;

    this.metrics.tierDistribution[decision.action]++;

    this.processingTimeSamples.push(processingTimeMs);
    if (this.processingTimeSamples.length > 1000) this.processingTimeSamples.shift();
    this.metrics.avgProcessingTimeMs =
      this.processingTimeSamples.reduce((a, b) => a + b, 0) /
      this.processingTimeSamples.length;
  }

  private buildAuditTrail(
    session: SessionModel,
    riskResult: RiskScoreResult,
    decision: EnforcementDecision,
    processingMs: number,
  ): string {
    return [
      `[ASF v${PIPELINE_VERSION}]`,
      sessionToAuditString(session),
      riskResult.details,
      `action=${decision.action}`,
      `allow=${decision.allow}`,
      `reasons=${decision.reasons.length > 0 ? decision.reasons.join('; ') : 'none'}`,
      `proc=${processingMs}ms`,
    ].join(' | ');
  }
}
