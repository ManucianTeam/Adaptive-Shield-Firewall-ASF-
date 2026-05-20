/**
 * ASF — Adaptive Shield Firewall
 * RequestPattern Model: Normalized behavioral fingerprint derived from
 * a series of HTTP requests. Used as the primary input to all detectors.
 */

export interface RequestPattern {
  // Identity
  userId: string;
  sessionId?: string;
  ip: string;

  // Request volume metrics
  requestCount: number;
  requestsPerMinute: number;
  requestsPerSecond: number;

  // Temporal metrics
  firstSeenMs: number;
  lastSeenMs: number;
  sessionDurationMs?: number;
  requestIntervalMs?: number[];   // raw interval array (ms between requests)
  requestIntervalCv?: number;     // coefficient of variation of intervals

  // Payload metrics
  avgPayloadBytes: number;
  maxPayloadBytes: number;
  minPayloadBytes: number;

  // Entropy metrics
  endpointEntropyScore: number;   // 0–1, entropy across visited endpoints
  headerEntropyScore: number;     // 0–1, entropy of HTTP header values

  // Error metrics
  errorRate: number;              // 0–1
  errorCount: number;
  successCount: number;

  // Endpoint distribution
  uniqueEndpoints: string[];
  endpointFrequency: Record<string, number>; // endpoint → count

  // Content signals
  contentHashes: string[];         // hashes of recent request bodies
  contentRepetitionScore: number;  // 0–1, how much content repeats

  // HTTP metadata
  userAgent?: string;
  acceptLanguage?: string;
  httpVersion?: string;
  tlsFingerprintId?: string;
}

/**
 * Build a RequestPattern from a collection of raw HTTP log entries.
 */
export function buildRequestPattern(
  userId: string,
  ip: string,
  events: RawRequestEvent[],
  sessionId?: string,
): RequestPattern {
  if (events.length === 0) {
    return emptyPattern(userId, ip, sessionId);
  }

  const sorted = [...events].sort((a, b) => a.timestampMs - b.timestampMs);
  const first = sorted[0];
  const last = sorted[sorted.length - 1];

  const sessionDurationMs = last.timestampMs - first.timestampMs;
  const sessionDurationMin = Math.max(sessionDurationMs / 60_000, 1 / 60);

  // Temporal intervals
  const intervals: number[] = [];
  for (let i = 1; i < sorted.length; i++) {
    intervals.push(sorted[i].timestampMs - sorted[i - 1].timestampMs);
  }

  // Endpoint distribution
  const endpointFrequency: Record<string, number> = {};
  for (const e of sorted) {
    endpointFrequency[e.endpoint] = (endpointFrequency[e.endpoint] ?? 0) + 1;
  }
  const uniqueEndpoints = Object.keys(endpointFrequency);

  // Payload
  const payloads = sorted.map((e) => e.payloadBytes ?? 0);
  const avgPayloadBytes = payloads.reduce((a, b) => a + b, 0) / payloads.length;
  const maxPayloadBytes = Math.max(...payloads);
  const minPayloadBytes = Math.min(...payloads);

  // Error metrics
  const errorCount = sorted.filter((e) => (e.statusCode ?? 200) >= 400).length;
  const successCount = sorted.length - errorCount;
  const errorRate = sorted.length > 0 ? errorCount / sorted.length : 0;

  // Content hashes
  const contentHashes = [...new Set(sorted.map((e) => e.contentHash).filter(Boolean) as string[])];
  const totalWithHash = sorted.filter((e) => e.contentHash).length;
  const contentRepetitionScore =
    totalWithHash > 0
      ? 1 - contentHashes.length / totalWithHash
      : 0;

  // Entropy
  const endpointEntropyScore = shannonEntropy(Object.values(endpointFrequency));
  const headerEntropyScore = calcHeaderEntropy(sorted);

  // Interval statistics
  const intervalCv =
    intervals.length > 1 ? coefficientOfVariation(intervals) : undefined;

  // Most common metadata
  const userAgents = sorted.map((e) => e.userAgent).filter(Boolean) as string[];
  const userAgent = mode(userAgents);
  const tlsIds = sorted.map((e) => e.tlsFingerprintId).filter(Boolean) as string[];
  const tlsFingerprintId = mode(tlsIds);

  return {
    userId,
    sessionId,
    ip,
    requestCount: sorted.length,
    requestsPerMinute: sorted.length / sessionDurationMin,
    requestsPerSecond: sorted.length / Math.max(sessionDurationMs / 1_000, 1),
    firstSeenMs: first.timestampMs,
    lastSeenMs: last.timestampMs,
    sessionDurationMs,
    requestIntervalMs: intervals,
    requestIntervalCv: intervalCv,
    avgPayloadBytes,
    maxPayloadBytes,
    minPayloadBytes,
    endpointEntropyScore,
    headerEntropyScore,
    errorRate,
    errorCount,
    successCount,
    uniqueEndpoints,
    endpointFrequency,
    contentHashes,
    contentRepetitionScore,
    userAgent,
    acceptLanguage: mode(sorted.map((e) => e.acceptLanguage).filter(Boolean) as string[]),
    httpVersion: mode(sorted.map((e) => e.httpVersion).filter(Boolean) as string[]),
    tlsFingerprintId,
  };
}

// ─── Supporting Types ─────────────────────────────────────────────────────────

export interface RawRequestEvent {
  endpoint: string;
  timestampMs: number;
  statusCode?: number;
  payloadBytes?: number;
  contentHash?: string;
  userAgent?: string;
  acceptLanguage?: string;
  httpVersion?: string;
  tlsFingerprintId?: string;
  headers?: Record<string, string>;
}

// ─── Math Helpers ─────────────────────────────────────────────────────────────

function shannonEntropy(counts: number[]): number {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0) return 0;
  const probs = counts.map((c) => c / total);
  const raw = -probs.reduce((acc, p) => (p > 0 ? acc + p * Math.log2(p) : acc), 0);
  const maxEntropy = Math.log2(counts.length || 1);
  return maxEntropy > 0 ? raw / maxEntropy : 0;
}

function coefficientOfVariation(values: number[]): number {
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  if (mean === 0) return 0;
  const variance =
    values.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / values.length;
  return Math.sqrt(variance) / mean;
}

function calcHeaderEntropy(events: RawRequestEvent[]): number {
  const headers = events.flatMap((e) => Object.values(e.headers ?? {}));
  if (headers.length === 0) return 0;

  const freq: Record<string, number> = {};
  for (const h of headers) freq[h] = (freq[h] ?? 0) + 1;
  return shannonEntropy(Object.values(freq));
}

function mode<T>(arr: T[]): T | undefined {
  if (arr.length === 0) return undefined;
  const freq = new Map<T, number>();
  for (const v of arr) freq.set(v, (freq.get(v) ?? 0) + 1);
  let max = 0;
  let result: T = arr[0];
  for (const [v, count] of freq.entries()) {
    if (count > max) { max = count; result = v; }
  }
  return result;
}

function emptyPattern(userId: string, ip: string, sessionId?: string): RequestPattern {
  return {
    userId, sessionId, ip,
    requestCount: 0,
    requestsPerMinute: 0, requestsPerSecond: 0,
    firstSeenMs: Date.now(), lastSeenMs: Date.now(),
    avgPayloadBytes: 0, maxPayloadBytes: 0, minPayloadBytes: 0,
    endpointEntropyScore: 0, headerEntropyScore: 0,
    errorRate: 0, errorCount: 0, successCount: 0,
    uniqueEndpoints: [], endpointFrequency: {},
    contentHashes: [], contentRepetitionScore: 0,
  };
}
