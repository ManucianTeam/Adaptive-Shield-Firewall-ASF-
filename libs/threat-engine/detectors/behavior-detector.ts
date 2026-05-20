/**
 * ASF — Adaptive Shield Firewall
 * Behavior Detector: Multi-dimensional behavioral coherence analysis.
 * Evaluates session continuity, API interaction rhythm, device consistency,
 * and navigation pattern entropy against expected behavioral manifolds.
 */

import { SessionModel } from '../models/session-model';
import { RequestPattern } from '../models/request-pattern';

export type BehaviorViolationType =
  | 'SESSION_DISCONTINUITY'
  | 'NAVIGATION_ENTROPY_HIGH'
  | 'DEVICE_FINGERPRINT_MISMATCH'
  | 'API_RHYTHM_ANOMALY'
  | 'USER_AGENT_INCONSISTENCY'
  | 'GEO_VELOCITY_VIOLATION'
  | 'INTERACTION_PATTERN_MISMATCH'
  | 'CREDENTIAL_SHARING_SIGNATURE';

export interface BehaviorViolation {
  type: BehaviorViolationType;
  severity: 'low' | 'medium' | 'high' | 'critical';
  score: number;        // 0–1 contribution
  evidence: string;
}

export interface BehaviorDetectionResult {
  isViolation: boolean;
  coherenceScore: number;    // 0–1, higher = more coherent/trustworthy
  violations: BehaviorViolation[];
  riskContribution: number;  // weighted composite 0–1
  sessionAuthenticity: 'AUTHENTIC' | 'SUSPICIOUS' | 'INAUTHENTIC' | 'UNKNOWN';
  details: string;
}

export interface BehaviorDetectorConfig {
  minSessionEventsForAnalysis: number;
  geoVelocityMaxKmPerHour: number;
  navigationEntropyThreshold: number;
  rhythmCvThreshold: number; // coefficient of variation threshold for request timing
  deviceFingerprintTolerance: number; // 0–1 similarity minimum
}

const DEFAULT_CONFIG: BehaviorDetectorConfig = {
  minSessionEventsForAnalysis: 3,
  geoVelocityMaxKmPerHour: 900,  // above commercial aviation → flag
  navigationEntropyThreshold: 0.9,
  rhythmCvThreshold: 0.8,
  deviceFingerprintTolerance: 0.6,
};

const SEVERITY_WEIGHTS: Record<BehaviorViolation['severity'], number> = {
  low: 0.1,
  medium: 0.25,
  high: 0.5,
  critical: 1.0,
};

export class BehaviorDetector {
  private readonly config: BehaviorDetectorConfig;
  // userId → historical session snapshots for continuity tracking
  private readonly sessionHistory: Map<string, SessionModel[]> = new Map();

  constructor(config: Partial<BehaviorDetectorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Analyze a session and request pattern for behavioral coherence violations.
   */
  public analyze(
    session: SessionModel,
    pattern: RequestPattern,
  ): BehaviorDetectionResult {
    const violations: BehaviorViolation[] = [];

    if (pattern.requestCount < this.config.minSessionEventsForAnalysis) {
      return {
        isViolation: false,
        coherenceScore: 1,
        violations: [],
        riskContribution: 0,
        sessionAuthenticity: 'UNKNOWN',
        details: `Insufficient events (${pattern.requestCount}) for behavioral analysis`,
      };
    }

    // ── Session continuity ────────────────────────────────────────────────
    const continuityViolation = this.checkSessionContinuity(session, pattern);
    if (continuityViolation) violations.push(continuityViolation);

    // ── Navigation entropy ────────────────────────────────────────────────
    const navEntropyViolation = this.checkNavigationEntropy(pattern);
    if (navEntropyViolation) violations.push(navEntropyViolation);

    // ── API request rhythm ────────────────────────────────────────────────
    const rhythmViolation = this.checkRequestRhythm(pattern);
    if (rhythmViolation) violations.push(rhythmViolation);

    // ── Geographic velocity ───────────────────────────────────────────────
    if (session.previousGeo && session.currentGeo) {
      const geoViolation = this.checkGeoVelocity(session);
      if (geoViolation) violations.push(geoViolation);
    }

    // ── Device fingerprint consistency ────────────────────────────────────
    const deviceViolation = this.checkDeviceConsistency(session, pattern);
    if (deviceViolation) violations.push(deviceViolation);

    // ── User-agent consistency ────────────────────────────────────────────
    const uaViolation = this.checkUserAgentConsistency(session);
    if (uaViolation) violations.push(uaViolation);

    // ── Credential sharing signature ──────────────────────────────────────
    const credentialViolation = this.checkCredentialSharing(session, pattern);
    if (credentialViolation) violations.push(credentialViolation);

    // Store session for future continuity checks
    this.recordSession(session.userId, session);

    // Compute composite scores
    const riskContribution = this.computeRiskContribution(violations);
    const coherenceScore = Math.max(0, 1 - riskContribution);
    const sessionAuthenticity = this.classifyAuthenticity(coherenceScore, violations);

    return {
      isViolation: violations.length > 0,
      coherenceScore: parseFloat(coherenceScore.toFixed(4)),
      violations,
      riskContribution: parseFloat(riskContribution.toFixed(4)),
      sessionAuthenticity,
      details:
        violations.length > 0
          ? `${violations.length} behavioral violation(s): ${violations.map((v) => v.type).join(', ')}`
          : 'Behavioral profile consistent with expected manifold',
    };
  }

  /**
   * Retrieve behavioral history for a user.
   */
  public getHistory(userId: string): SessionModel[] {
    return this.sessionHistory.get(userId) ?? [];
  }

  /**
   * Clear session history for a user (e.g. on logout).
   */
  public clearHistory(userId: string): void {
    this.sessionHistory.delete(userId);
  }

  // ─── Private Checks ───────────────────────────────────────────────────────────

  private checkSessionContinuity(
    session: SessionModel,
    pattern: RequestPattern,
  ): BehaviorViolation | null {
    const history = this.sessionHistory.get(session.userId) ?? [];
    if (history.length === 0) return null;

    const last = history[history.length - 1];
    const timeDeltaMs = session.createdAt - (last.lastActivityAt ?? last.createdAt);

    // Sudden session gap with completely different fingerprint → suspicious
    if (timeDeltaMs < 1_000 && session.deviceFingerprintId !== last.deviceFingerprintId) {
      return {
        type: 'SESSION_DISCONTINUITY',
        severity: 'high',
        score: 0.8,
        evidence: `Session fingerprint changed within ${timeDeltaMs}ms of previous session`,
      };
    }

    return null;
  }

  private checkNavigationEntropy(pattern: RequestPattern): BehaviorViolation | null {
    if (pattern.endpointEntropyScore > this.config.navigationEntropyThreshold) {
      const excess = pattern.endpointEntropyScore - this.config.navigationEntropyThreshold;
      const score = Math.min(excess / (1 - this.config.navigationEntropyThreshold), 1);
      return {
        type: 'NAVIGATION_ENTROPY_HIGH',
        severity: score > 0.7 ? 'high' : 'medium',
        score: parseFloat(score.toFixed(4)),
        evidence: `Navigation entropy ${pattern.endpointEntropyScore.toFixed(3)} exceeds threshold ${this.config.navigationEntropyThreshold}`,
      };
    }
    return null;
  }

  private checkRequestRhythm(pattern: RequestPattern): BehaviorViolation | null {
    // Coefficient of variation of request intervals (stddev/mean)
    if (
      pattern.requestIntervalCv !== undefined &&
      pattern.requestIntervalCv > this.config.rhythmCvThreshold
    ) {
      const score = Math.min(
        pattern.requestIntervalCv / (this.config.rhythmCvThreshold * 2),
        1,
      );
      const isBot = pattern.requestIntervalCv < 0.1; // Too regular = bot
      return {
        type: 'API_RHYTHM_ANOMALY',
        severity: isBot ? 'critical' : 'medium',
        score: parseFloat(score.toFixed(4)),
        evidence: isBot
          ? `Suspiciously uniform request rhythm (CV=${pattern.requestIntervalCv.toFixed(3)}) — possible automation`
          : `High rhythm variance (CV=${pattern.requestIntervalCv.toFixed(3)}) — possible burst/coordination`,
      };
    }
    return null;
  }

  private checkGeoVelocity(session: SessionModel): BehaviorViolation | null {
    if (!session.previousGeo || !session.currentGeo) return null;

    const distKm = this.haversineKm(
      session.previousGeo.lat,
      session.previousGeo.lon,
      session.currentGeo.lat,
      session.currentGeo.lon,
    );

    const timeDeltaHours =
      (session.createdAt - (session.previousGeo.timestampMs ?? session.createdAt)) / 3_600_000;

    if (timeDeltaHours <= 0) return null;

    const velocityKmH = distKm / timeDeltaHours;

    if (velocityKmH > this.config.geoVelocityMaxKmPerHour) {
      return {
        type: 'GEO_VELOCITY_VIOLATION',
        severity: 'critical',
        score: Math.min(velocityKmH / (this.config.geoVelocityMaxKmPerHour * 2), 1),
        evidence: `Impossible geo-velocity: ${velocityKmH.toFixed(0)} km/h over ${distKm.toFixed(0)} km in ${(timeDeltaHours * 60).toFixed(1)} minutes`,
      };
    }

    return null;
  }

  private checkDeviceConsistency(
    session: SessionModel,
    pattern: RequestPattern,
  ): BehaviorViolation | null {
    const history = this.sessionHistory.get(session.userId) ?? [];
    if (history.length === 0) return null;

    const knownDevices = new Set(history.map((s) => s.deviceFingerprintId).filter(Boolean));
    if (!knownDevices.has(session.deviceFingerprintId)) {
      return {
        type: 'DEVICE_FINGERPRINT_MISMATCH',
        severity: 'medium',
        score: 0.5,
        evidence: `Unknown device fingerprint ${session.deviceFingerprintId} — not seen in ${history.length} prior sessions`,
      };
    }

    return null;
  }

  private checkUserAgentConsistency(session: SessionModel): BehaviorViolation | null {
    const history = this.sessionHistory.get(session.userId) ?? [];
    if (history.length === 0) return null;

    const knownUAs = new Set(history.map((s) => s.userAgent));
    if (session.userAgent && !knownUAs.has(session.userAgent)) {
      const similarity = this.uaSimilarity(
        session.userAgent,
        [...knownUAs].filter(Boolean) as string[],
      );
      if (similarity < this.config.deviceFingerprintTolerance) {
        return {
          type: 'USER_AGENT_INCONSISTENCY',
          severity: 'low',
          score: 1 - similarity,
          evidence: `UA "${session.userAgent.slice(0, 60)}…" dissimilar to ${knownUAs.size} known UA(s) (sim=${similarity.toFixed(2)})`,
        };
      }
    }

    return null;
  }

  private checkCredentialSharing(
    session: SessionModel,
    pattern: RequestPattern,
  ): BehaviorViolation | null {
    // High request rate + multiple simultaneous geos = credential sharing signal
    if (
      pattern.requestsPerMinute > 60 &&
      session.concurrentSessionCount !== undefined &&
      session.concurrentSessionCount > 3
    ) {
      return {
        type: 'CREDENTIAL_SHARING_SIGNATURE',
        severity: 'high',
        score: 0.75,
        evidence: `${session.concurrentSessionCount} concurrent sessions with ${pattern.requestsPerMinute} req/min — credential sharing signature`,
      };
    }
    return null;
  }

  private computeRiskContribution(violations: BehaviorViolation[]): number {
    if (violations.length === 0) return 0;
    const total = violations.reduce(
      (sum, v) => sum + v.score * SEVERITY_WEIGHTS[v.severity],
      0,
    );
    return Math.min(total, 1);
  }

  private classifyAuthenticity(
    coherence: number,
    violations: BehaviorViolation[],
  ): BehaviorDetectionResult['sessionAuthenticity'] {
    const hasCritical = violations.some((v) => v.severity === 'critical');
    if (hasCritical || coherence < 0.2) return 'INAUTHENTIC';
    if (coherence < 0.6) return 'SUSPICIOUS';
    if (coherence >= 0.8) return 'AUTHENTIC';
    return 'SUSPICIOUS';
  }

  private recordSession(userId: string, session: SessionModel): void {
    if (!this.sessionHistory.has(userId)) this.sessionHistory.set(userId, []);
    const history = this.sessionHistory.get(userId)!;
    history.push(session);
    if (history.length > 20) history.shift(); // keep last 20 sessions
  }

  private haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
    const R = 6371;
    const dLat = ((lat2 - lat1) * Math.PI) / 180;
    const dLon = ((lon2 - lon1) * Math.PI) / 180;
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos((lat1 * Math.PI) / 180) *
        Math.cos((lat2 * Math.PI) / 180) *
        Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  private uaSimilarity(ua: string, known: string[]): number {
    if (known.length === 0) return 0;
    const scores = known.map((k) => this.bigramSimilarity(ua, k));
    return Math.max(...scores);
  }

  private bigramSimilarity(a: string, b: string): number {
    const getBigrams = (s: string) => {
      const bg = new Set<string>();
      for (let i = 0; i < s.length - 1; i++) bg.add(s.slice(i, i + 2));
      return bg;
    };
    const bgA = getBigrams(a);
    const bgB = getBigrams(b);
    const intersection = [...bgA].filter((x) => bgB.has(x)).length;
    return (2 * intersection) / (bgA.size + bgB.size) || 0;
  }
}
