/**
 * ASF — Adaptive Shield Firewall
 * Shared Types: Common interfaces, enums, and type aliases
 * used across both race-protection and threat-engine libs.
 */

// ── Identity ──────────────────────────────────────────────────────────────────

export type UserId = string;
export type SessionId = string;
export type IpAddress = string;
export type ResourceKey = string;   // e.g. "order:9182", "account:user42"
export type EndpointPath = string;  // e.g. "/api/payment"
export type TraceId = string;

// ── Risk ──────────────────────────────────────────────────────────────────────

/** 0–1 normalized score */
export type NormalizedScore = number;

export type EnforcementTier =
  | 'PASSIVE_MONITOR'
  | 'SOFT_CHALLENGE'
  | 'RATE_LIMIT'
  | 'HARD_CHALLENGE'
  | 'THROTTLE'
  | 'BLOCK'
  | 'IMMEDIATE_TERMINATE';

export type ThreatCategory =
  | 'BOT'
  | 'SCRAPER'
  | 'BRUTE_FORCE'
  | 'RACE_CONDITION'
  | 'ANOMALY'
  | 'SPAM'
  | 'REPLAY'
  | 'CREDENTIAL_STUFFING'
  | 'APT';

export type SeverityLevel = 'info' | 'low' | 'medium' | 'high' | 'critical';

// ── Request Context ───────────────────────────────────────────────────────────

export interface RequestContext {
  userId: UserId;
  sessionId?: SessionId;
  ip: IpAddress;
  endpoint: EndpointPath;
  method?: string;
  userAgent?: string;
  timestampMs: number;
  traceId?: TraceId;
  headers?: Record<string, string>;
  payloadBytes?: number;
  statusCode?: number;
}

// ── Detection Output ──────────────────────────────────────────────────────────

export interface DetectorOutput {
  detected: boolean;
  score: NormalizedScore;
  confidence: NormalizedScore;
  category?: ThreatCategory;
  severity?: SeverityLevel;
  details: string;
  metadata?: Record<string, unknown>;
}

// ── Lock ──────────────────────────────────────────────────────────────────────

export interface LockHandle {
  lockId: string;
  resource: ResourceKey;
  acquiredAt: number;
  expiresAt: number;
  strategy: 'redis' | 'transaction' | 'hybrid';
}

export interface LockOptions {
  ttlMs?: number;
  retries?: number;
  retryDelayMs?: number;
}

// ── Queue ─────────────────────────────────────────────────────────────────────

export type JobStatus = 'pending' | 'running' | 'completed' | 'failed' | 'expired';
export type JobPriority = 'critical' | 'high' | 'normal' | 'low';

// ── Geo ───────────────────────────────────────────────────────────────────────

export interface GeoCoord {
  lat: number;
  lon: number;
  timestampMs?: number;
  countryCode?: string;
  city?: string;
}

// ── Behavioral Fingerprint ────────────────────────────────────────────────────

export interface BehavioralFingerprint {
  userId: UserId;
  deviceId?: string;
  tlsFingerprintId?: string;
  userAgent?: string;
  endpointEntropyScore: NormalizedScore;
  headerEntropyScore: NormalizedScore;
  requestRhythmCv?: number;
  geoStability?: NormalizedScore;
  sessionAge?: number;
  computedAt: number;
}

// ── Telemetry Event ───────────────────────────────────────────────────────────

export interface TelemetryEvent {
  eventId: string;
  eventType: string;
  userId?: UserId;
  sessionId?: SessionId;
  ip?: IpAddress;
  endpoint?: EndpointPath;
  score?: NormalizedScore;
  tier?: EnforcementTier;
  processingMs?: number;
  timestampMs: number;
  payload?: Record<string, unknown>;
}

// ── Health ────────────────────────────────────────────────────────────────────

export interface ComponentHealth {
  name: string;
  status: 'healthy' | 'degraded' | 'unhealthy';
  latencyMs?: number;
  details?: string;
}

export interface SystemHealth {
  overall: 'healthy' | 'degraded' | 'unhealthy';
  components: ComponentHealth[];
  checkedAt: number;
}

// ── Result Envelope ───────────────────────────────────────────────────────────

export interface Result<T, E = string> {
  ok: boolean;
  value?: T;
  error?: E;
}

export function Ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function Err<T>(error: string): Result<T> {
  return { ok: false, error };
}
