/**
 * ASF — Adaptive Shield Firewall
 * Behavioral Fingerprint Engine: Constructs multi-dimensional probabilistic
 * identity models from entropy-based analysis across HTTP, TLS, device,
 * temporal, and interaction rhythm vectors.
 *
 * Each fingerprint is a continuously-updated distribution, not a static hash.
 * Identity is assessed as probabilistic coherence with prior behavioral manifold.
 */

import { shannonEntropy, coefficientOfVariation, ema, clamp, sha256, CircularBuffer, TtlMap } from '../shared/utils';
import { BehavioralFingerprint, UserId, NormalizedScore } from '../shared/types';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface FingerprintInput {
  userId: UserId;
  userAgent?: string;
  acceptLanguage?: string;
  httpVersion?: string;
  tlsFingerprintId?: string;   // JA3/JA4
  deviceFingerprintId?: string;
  headers?: Record<string, string>;
  endpoint: string;
  timestampMs: number;
  payloadBytes?: number;
  statusCode?: number;
}

export interface FingerprintProfile {
  userId: UserId;
  fingerprint: BehavioralFingerprint;

  // Raw distributions
  endpointCounts: Record<string, number>;
  headerValueCounts: Record<string, number>;
  requestIntervals: number[];
  payloadSizes: number[];
  userAgents: Set<string>;
  tlsIds: Set<string>;
  deviceIds: Set<string>;

  // Derived
  identityStabilityScore: NormalizedScore;   // 0=chaotic, 1=consistent
  spoofingLikelihood: NormalizedScore;
  automationLikelihood: NormalizedScore;

  totalObservations: number;
  firstSeenMs: number;
  lastSeenMs: number;
}

export interface FingerprintDelta {
  userId: UserId;
  previous: BehavioralFingerprint;
  current: BehavioralFingerprint;
  driftScore: NormalizedScore;          // 0=no drift, 1=complete identity change
  changedDimensions: FingerprintDimension[];
  isSuspiciousTransition: boolean;
}

export type FingerprintDimension =
  | 'USER_AGENT'
  | 'TLS_FINGERPRINT'
  | 'DEVICE_ID'
  | 'ENDPOINT_ENTROPY'
  | 'HEADER_ENTROPY'
  | 'REQUEST_RHYTHM'
  | 'PAYLOAD_VARIANCE';

export interface FingerprintEngineConfig {
  maxProfileAgeSec: number;
  emaAlpha: number;             // decay for rolling averages
  minObservationsForProfile: number;
  spoofingUaThreshold: number;  // number of distinct UAs before flagging
  automationCvThreshold: number; // CV below this = too uniform = automation
  driftThreshold: NormalizedScore;
}

const DEFAULT_CONFIG: FingerprintEngineConfig = {
  maxProfileAgeSec: 3600,
  emaAlpha: 0.15,
  minObservationsForProfile: 5,
  spoofingUaThreshold: 4,
  automationCvThreshold: 0.08,
  driftThreshold: 0.4,
};

// ── Engine ────────────────────────────────────────────────────────────────────

export class BehavioralFingerprintEngine {
  private readonly config: FingerprintEngineConfig;
  private readonly profiles: TtlMap<UserId, FingerprintProfile>;
  private readonly recentDeltas: CircularBuffer<FingerprintDelta>;

  constructor(config: Partial<FingerprintEngineConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.profiles = new TtlMap(this.config.maxProfileAgeSec * 1000);
    this.recentDeltas = new CircularBuffer(500);
  }

  /**
   * Ingest a new request observation and update the user's fingerprint profile.
   * Returns the updated fingerprint and any detected drift delta.
   */
  public observe(input: FingerprintInput): {
    fingerprint: BehavioralFingerprint;
    delta: FingerprintDelta | null;
    profile: FingerprintProfile;
  } {
    const existing = this.profiles.get(input.userId);
    const profile = existing ?? this.initProfile(input);

    const prevFingerprint = existing ? { ...existing.fingerprint } : null;

    // Update all distributions
    this.updateProfile(profile, input);

    // Recompute fingerprint from updated profile
    const fingerprint = this.computeFingerprint(profile);
    profile.fingerprint = fingerprint;
    profile.lastSeenMs = input.timestampMs;
    profile.totalObservations++;

    this.profiles.set(input.userId, profile);

    // Compute drift delta if we had a prior snapshot
    let delta: FingerprintDelta | null = null;
    if (prevFingerprint && profile.totalObservations > this.config.minObservationsForProfile) {
      delta = this.computeDelta(input.userId, prevFingerprint, fingerprint);
      if (delta.driftScore > 0.1) this.recentDeltas.push(delta);
    }

    return { fingerprint, delta, profile };
  }

  /**
   * Retrieve current fingerprint profile for a user.
   */
  public getProfile(userId: UserId): FingerprintProfile | undefined {
    return this.profiles.get(userId);
  }

  /**
   * Compare a new input against an existing profile without updating it.
   * Returns a coherence score: 1 = perfectly consistent, 0 = complete anomaly.
   */
  public assessCoherence(userId: UserId, input: FingerprintInput): NormalizedScore {
    const profile = this.profiles.get(userId);
    if (!profile || profile.totalObservations < this.config.minObservationsForProfile) {
      return 0.5; // insufficient history → neutral
    }

    let coherence = 1.0;

    // UA consistency
    if (input.userAgent && !profile.userAgents.has(input.userAgent)) {
      const uaSim = this.maxUaSimilarity(input.userAgent, [...profile.userAgents]);
      coherence -= (1 - uaSim) * 0.25;
    }

    // TLS consistency
    if (input.tlsFingerprintId && !profile.tlsIds.has(input.tlsFingerprintId)) {
      coherence -= 0.3;
    }

    // Device consistency
    if (input.deviceFingerprintId && !profile.deviceIds.has(input.deviceFingerprintId)) {
      coherence -= 0.2;
    }

    // Endpoint novelty
    const knownEndpoints = Object.keys(profile.endpointCounts);
    if (!knownEndpoints.includes(input.endpoint)) {
      const noveltyPenalty = 1 / (knownEndpoints.length + 1);
      coherence -= noveltyPenalty * 0.15;
    }

    return clamp(coherence);
  }

  /**
   * Evict expired profiles. Returns count of evicted entries.
   */
  public evict(): number {
    return this.profiles.evict();
  }

  /**
   * Recent suspicious drift deltas (for threat intelligence feedback).
   */
  public recentSuspiciousDeltas(): FingerprintDelta[] {
    return this.recentDeltas.toArray().filter((d) => d.isSuspiciousTransition);
  }

  // ─── Private ────────────────────────────────────────────────────────────────

  private initProfile(input: FingerprintInput): FingerprintProfile {
    const blank: BehavioralFingerprint = {
      userId: input.userId,
      userAgent: input.userAgent,
      tlsFingerprintId: input.tlsFingerprintId,
      deviceId: input.deviceFingerprintId,
      endpointEntropyScore: 0,
      headerEntropyScore: 0,
      computedAt: input.timestampMs,
    };
    return {
      userId: input.userId,
      fingerprint: blank,
      endpointCounts: {},
      headerValueCounts: {},
      requestIntervals: [],
      payloadSizes: [],
      userAgents: new Set(),
      tlsIds: new Set(),
      deviceIds: new Set(),
      identityStabilityScore: 1,
      spoofingLikelihood: 0,
      automationLikelihood: 0,
      totalObservations: 0,
      firstSeenMs: input.timestampMs,
      lastSeenMs: input.timestampMs,
    };
  }

  private updateProfile(profile: FingerprintProfile, input: FingerprintInput): void {
    // Endpoint distribution
    profile.endpointCounts[input.endpoint] =
      (profile.endpointCounts[input.endpoint] ?? 0) + 1;

    // Header entropy
    if (input.headers) {
      for (const [k, v] of Object.entries(input.headers)) {
        const key = `${k}:${v}`;
        profile.headerValueCounts[key] = (profile.headerValueCounts[key] ?? 0) + 1;
      }
    }

    // Request intervals
    if (profile.lastSeenMs > 0) {
      const interval = input.timestampMs - profile.lastSeenMs;
      if (interval > 0 && interval < 300_000) {
        profile.requestIntervals.push(interval);
        if (profile.requestIntervals.length > 200) profile.requestIntervals.shift();
      }
    }

    // Payload sizes
    if (input.payloadBytes !== undefined) {
      profile.payloadSizes.push(input.payloadBytes);
      if (profile.payloadSizes.length > 200) profile.payloadSizes.shift();
    }

    // Identity sets
    if (input.userAgent) profile.userAgents.add(input.userAgent);
    if (input.tlsFingerprintId) profile.tlsIds.add(input.tlsFingerprintId);
    if (input.deviceFingerprintId) profile.deviceIds.add(input.deviceFingerprintId);
  }

  private computeFingerprint(profile: FingerprintProfile): BehavioralFingerprint {
    const endpointEntropy = shannonEntropy(Object.values(profile.endpointCounts));
    const headerEntropy = shannonEntropy(Object.values(profile.headerValueCounts));
    const intervalCv = profile.requestIntervals.length > 2
      ? coefficientOfVariation(profile.requestIntervals)
      : undefined;

    // Spoofing: many distinct UAs
    const spoofingLikelihood = clamp(
      (profile.userAgents.size - 1) / (this.config.spoofingUaThreshold - 1),
    );

    // Automation: suspiciously uniform request rhythm
    const automationLikelihood =
      intervalCv !== undefined && intervalCv < this.config.automationCvThreshold
        ? clamp(1 - intervalCv / this.config.automationCvThreshold)
        : 0;

    profile.spoofingLikelihood = spoofingLikelihood;
    profile.automationLikelihood = automationLikelihood;
    profile.identityStabilityScore = clamp(1 - spoofingLikelihood * 0.5 - automationLikelihood * 0.5);

    // Geo stability placeholder (populated externally)
    const geoStability = profile.fingerprint.geoStability;

    return {
      userId: profile.userId,
      userAgent: [...profile.userAgents].at(-1),
      tlsFingerprintId: [...profile.tlsIds].at(-1),
      deviceId: [...profile.deviceIds].at(-1),
      endpointEntropyScore: parseFloat(endpointEntropy.toFixed(4)),
      headerEntropyScore: parseFloat(headerEntropy.toFixed(4)),
      requestRhythmCv: intervalCv !== undefined ? parseFloat(intervalCv.toFixed(4)) : undefined,
      geoStability,
      sessionAge: profile.lastSeenMs - profile.firstSeenMs,
      computedAt: Date.now(),
    };
  }

  private computeDelta(
    userId: UserId,
    prev: BehavioralFingerprint,
    curr: BehavioralFingerprint,
  ): FingerprintDelta {
    const changed: FingerprintDimension[] = [];
    let driftScore = 0;

    if (prev.userAgent !== curr.userAgent) { changed.push('USER_AGENT'); driftScore += 0.25; }
    if (prev.tlsFingerprintId !== curr.tlsFingerprintId) { changed.push('TLS_FINGERPRINT'); driftScore += 0.3; }
    if (prev.deviceId !== curr.deviceId) { changed.push('DEVICE_ID'); driftScore += 0.2; }

    const entropyDrift = Math.abs(prev.endpointEntropyScore - curr.endpointEntropyScore);
    if (entropyDrift > 0.2) { changed.push('ENDPOINT_ENTROPY'); driftScore += entropyDrift * 0.5; }

    const headerDrift = Math.abs(prev.headerEntropyScore - curr.headerEntropyScore);
    if (headerDrift > 0.2) { changed.push('HEADER_ENTROPY'); driftScore += headerDrift * 0.3; }

    if (prev.requestRhythmCv !== undefined && curr.requestRhythmCv !== undefined) {
      const rhythmDrift = Math.abs(prev.requestRhythmCv - curr.requestRhythmCv);
      if (rhythmDrift > 0.3) { changed.push('REQUEST_RHYTHM'); driftScore += rhythmDrift * 0.2; }
    }

    driftScore = clamp(driftScore);

    return {
      userId,
      previous: prev,
      current: curr,
      driftScore: parseFloat(driftScore.toFixed(4)),
      changedDimensions: changed,
      isSuspiciousTransition: driftScore > this.config.driftThreshold,
    };
  }

  private maxUaSimilarity(ua: string, known: string[]): number {
    if (known.length === 0) return 0;
    // Quick bigram similarity
    const bg = (s: string) => new Set(Array.from({ length: s.length - 1 }, (_, i) => s.slice(i, i + 2)));
    const bgA = bg(ua);
    return Math.max(...known.map((k) => {
      const bgB = bg(k);
      const inter = [...bgA].filter((x) => bgB.has(x)).length;
      return (2 * inter) / (bgA.size + bgB.size || 1);
    }));
  }
}
