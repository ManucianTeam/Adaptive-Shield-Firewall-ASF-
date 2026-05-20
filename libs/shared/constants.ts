/**
 * ASF — Adaptive Shield Firewall
 * Shared Constants: System-wide constants used across all lib modules.
 */

// ── Risk Score Weights (ASF core formula) ─────────────────────────────────────
export const RISK_WEIGHTS = {
  BOT_BEHAVIOR: 0.2,
  TRAFFIC_ANOMALY: 0.3,
  CONCURRENCY_CONFLICT: 0.3,
  BEHAVIORAL_DEVIATION: 0.2,
} as const;

// ── Enforcement Tier Thresholds ───────────────────────────────────────────────
export const ENFORCEMENT_THRESHOLDS = {
  PASSIVE_MONITOR: 0.0,
  SOFT_CHALLENGE: 0.25,
  RATE_LIMIT: 0.40,
  HARD_CHALLENGE: 0.55,
  THROTTLE: 0.65,
  BLOCK: 0.78,
  IMMEDIATE_TERMINATE: 0.92,
} as const;

// ── Sliding Window Defaults ───────────────────────────────────────────────────
export const WINDOW_DEFAULTS = {
  SHORT_MS: 5_000,
  MEDIUM_MS: 60_000,
  LONG_MS: 900_000,
  SESSION_TTL_MS: 3_600_000,
} as const;

// ── Redis Key Prefixes ────────────────────────────────────────────────────────
export const REDIS_PREFIXES = {
  LOCK: 'asf:lock:',
  SESSION: 'asf:session:',
  RATE: 'asf:rate:',
  BLACKLIST: 'asf:blacklist:',
  FINGERPRINT: 'asf:fp:',
} as const;

// ── Entropy Thresholds ────────────────────────────────────────────────────────
export const ENTROPY = {
  LOW_THRESHOLD: 0.3,    // below = suspiciously uniform
  HIGH_THRESHOLD: 0.9,   // above = chaotic/scraping
  BOT_UNIFORM: 0.05,     // near-zero = robotic precision
} as const;

// ── Bot Detection ─────────────────────────────────────────────────────────────
export const BOT = {
  MIN_UA_LENGTH: 10,
  MAX_RPS_HUMAN: 3,
  MAX_RPS_AUTOMATED: 30,
  MIN_INTERVAL_MS: 50,
} as const;

// ── Lock Defaults ─────────────────────────────────────────────────────────────
export const LOCK_DEFAULTS = {
  TTL_MS: 5_000,
  RETRIES: 3,
  RETRY_DELAY_MS: 100,
} as const;

// ── Score Ceilings ────────────────────────────────────────────────────────────
export const SCORE = {
  MIN: 0,
  MAX: 1,
  HIGH_RISK: 0.65,
  CRITICAL: 0.9,
} as const;

// ── Pipeline Version ──────────────────────────────────────────────────────────
export const ASF_VERSION = '1.0.0';
