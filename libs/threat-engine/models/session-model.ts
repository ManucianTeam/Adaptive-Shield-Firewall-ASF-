/**
 * ASF — Adaptive Shield Firewall
 * SessionModel: Probabilistic behavioral identity container representing
 * a user's session state, device fingerprint, and geo-temporal context.
 */

export type SessionStatus = 'active' | 'idle' | 'expired' | 'terminated' | 'suspicious';
export type AuthMethod = 'jwt' | 'session_cookie' | 'api_key' | 'oauth' | 'mfa' | 'anonymous';

export interface GeoPoint {
  lat: number;
  lon: number;
  countryCode?: string;
  region?: string;
  city?: string;
  isp?: string;
  isVpn?: boolean;
  isTor?: boolean;
  isDatacenter?: boolean;
  timestampMs?: number;
}

export interface DeviceProfile {
  fingerprintId: string;
  platform?: string;          // 'web' | 'ios' | 'android' | 'api'
  osFamily?: string;
  browserFamily?: string;
  screenResolution?: string;
  colorDepth?: number;
  timezone?: string;
  language?: string;
  plugins?: string[];
  webglRenderer?: string;
  canvasFingerprint?: string;
  audioFingerprint?: string;
}

export interface TlsProfile {
  fingerprintId: string;       // JA3 or JA4 fingerprint
  cipherSuites?: string[];
  extensions?: string[];
  tlsVersion?: string;
}

export interface SessionThreatIndicators {
  vpnDetected: boolean;
  torDetected: boolean;
  datacenterIp: boolean;
  knownMaliciousIp: boolean;
  recentAbuseReport: boolean;
  unusualTimezone: boolean;
  deviceSpoofingLikely: boolean;
}

export interface SessionModel {
  // Core identity
  sessionId: string;
  userId: string;
  authMethod: AuthMethod;
  jwtTokenId?: string;

  // Temporal
  createdAt: number;
  lastActivityAt?: number;
  expiresAt?: number;

  // Device
  deviceFingerprintId?: string;
  deviceProfile?: DeviceProfile;
  tlsProfile?: TlsProfile;
  userAgent?: string;
  acceptLanguage?: string;
  httpVersion?: string;

  // Geo
  currentGeo?: GeoPoint;
  previousGeo?: GeoPoint;

  // Session state
  status: SessionStatus;
  requestCount: number;
  errorCount: number;
  concurrentSessionCount?: number;

  // Threat indicators
  threatIndicators?: SessionThreatIndicators;

  // Risk scores (populated by scoring pipeline)
  currentRiskScore?: number;
  peakRiskScore?: number;
  riskHistory?: Array<{ score: number; timestampMs: number }>;

  // Behavioral baseline
  avgRequestsPerMinute?: number;
  avgPayloadBytes?: number;
  primaryEndpoints?: string[];
}

/**
 * Create a minimal SessionModel from HTTP request context.
 */
export function createSession(
  partial: Partial<SessionModel> & {
    sessionId: string;
    userId: string;
    authMethod: AuthMethod;
  },
): SessionModel {
  return {
    status: 'active',
    requestCount: 0,
    errorCount: 0,
    createdAt: Date.now(),
    ...partial,
  };
}

/**
 * Update a session with new request data (mutates and returns).
 */
export function updateSession(
  session: SessionModel,
  patch: {
    lastActivityAt?: number;
    status?: SessionStatus;
    currentGeo?: GeoPoint;
    riskScore?: number;
    requestIncrement?: number;
    errorIncrement?: number;
  },
): SessionModel {
  const now = Date.now();

  if (patch.lastActivityAt !== undefined) session.lastActivityAt = patch.lastActivityAt;
  else session.lastActivityAt = now;

  if (patch.status !== undefined) session.status = patch.status;

  if (patch.currentGeo !== undefined) {
    if (session.currentGeo) session.previousGeo = { ...session.currentGeo };
    session.currentGeo = { ...patch.currentGeo, timestampMs: now };
  }

  if (patch.riskScore !== undefined) {
    session.currentRiskScore = patch.riskScore;
    if (session.peakRiskScore === undefined || patch.riskScore > session.peakRiskScore) {
      session.peakRiskScore = patch.riskScore;
    }
    if (!session.riskHistory) session.riskHistory = [];
    session.riskHistory.push({ score: patch.riskScore, timestampMs: now });
    // Keep last 50 risk entries
    if (session.riskHistory.length > 50) session.riskHistory.shift();
  }

  if (patch.requestIncrement) session.requestCount += patch.requestIncrement;
  if (patch.errorIncrement) session.errorCount += patch.errorIncrement;

  return session;
}

/**
 * Determine if a session has expired based on TTL.
 */
export function isSessionExpired(session: SessionModel, ttlMs: number = 3_600_000): boolean {
  const lastActivity = session.lastActivityAt ?? session.createdAt;
  return Date.now() - lastActivity > ttlMs;
}

/**
 * Compute a simple session trust score (0–1) based on available signals.
 */
export function calcSessionTrustScore(session: SessionModel): number {
  let trust = 1.0;

  const indicators = session.threatIndicators;
  if (!indicators) return trust;

  if (indicators.torDetected) trust -= 0.4;
  if (indicators.vpnDetected) trust -= 0.15;
  if (indicators.knownMaliciousIp) trust -= 0.5;
  if (indicators.datacenterIp) trust -= 0.1;
  if (indicators.recentAbuseReport) trust -= 0.3;
  if (indicators.deviceSpoofingLikely) trust -= 0.35;
  if (indicators.unusualTimezone) trust -= 0.05;

  return Math.max(0, Math.min(1, trust));
}

/**
 * Serialize a SessionModel to a compact audit string.
 */
export function sessionToAuditString(session: SessionModel): string {
  return [
    `sid=${session.sessionId.slice(0, 12)}`,
    `uid=${session.userId}`,
    `auth=${session.authMethod}`,
    `status=${session.status}`,
    `risk=${(session.currentRiskScore ?? 0).toFixed(3)}`,
    `reqs=${session.requestCount}`,
    `errs=${session.errorCount}`,
    session.currentGeo ? `geo=${session.currentGeo.countryCode ?? '?'}` : null,
    session.deviceFingerprintId ? `dfp=${session.deviceFingerprintId.slice(0, 8)}` : null,
  ]
    .filter(Boolean)
    .join(' | ');
}
