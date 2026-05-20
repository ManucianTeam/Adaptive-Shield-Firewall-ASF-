/**
 * ASF — Adaptive Shield Firewall
 * Brute Force Detector: Sliding-window credential attack detection with
 * progressive backoff modeling, distributed attempt correlation, and
 * account takeover risk scoring.
 */

export type BruteForceAttackType =
  | 'CREDENTIAL_STUFFING'
  | 'PASSWORD_SPRAY'
  | 'ACCOUNT_ENUMERATION'
  | 'TOKEN_BRUTEFORCE'
  | 'OTP_BRUTEFORCE'
  | 'API_KEY_BRUTEFORCE';

export interface BruteForceEvent {
  userId?: string;
  ip: string;
  endpoint: string;
  success: boolean;
  timestampMs: number;
  userAgent?: string;
  attemptType: 'auth' | 'otp' | 'token' | 'api_key' | 'enum';
}

export interface BruteForceResult {
  isAttack: boolean;
  attackType: BruteForceAttackType | null;
  riskScore: number;        // 0–1
  failureCount: number;
  windowFailureRate: number;
  recommendation: 'ALLOW' | 'CAPTCHA' | 'THROTTLE' | 'LOCKOUT' | 'BLOCK';
  lockoutUntil: number | null;
  details: string;
}

export interface AttemptWindow {
  ip: string;
  endpoint: string;
  events: BruteForceEvent[];
  windowStartMs: number;
  totalAttempts: number;
  failedAttempts: number;
  uniqueUsers: Set<string>;
  lockedUntil: number | null;
}

export interface BruteForceDetectorConfig {
  windowMs: number;
  maxFailuresBeforeCaptcha: number;
  maxFailuresBeforeThrottle: number;
  maxFailuresBeforeLockout: number;
  lockoutDurationMs: number;
  sprayDetectionThreshold: number; // unique accounts attacked from one IP
  stuffingRateThreshold: number;   // failures/second indicating stuffing
  enumDetectionThreshold: number;  // sequential account probe count
}

const DEFAULT_CONFIG: BruteForceDetectorConfig = {
  windowMs: 60_000,
  maxFailuresBeforeCaptcha: 3,
  maxFailuresBeforeThrottle: 5,
  maxFailuresBeforeLockout: 10,
  lockoutDurationMs: 900_000, // 15 minutes
  sprayDetectionThreshold: 5,
  stuffingRateThreshold: 2,
  enumDetectionThreshold: 10,
};

export class BruteForceDetector {
  private readonly config: BruteForceDetectorConfig;
  // key: `${ip}:${endpoint}`
  private readonly windows: Map<string, AttemptWindow> = new Map();

  constructor(config: Partial<BruteForceDetectorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Record an authentication event and evaluate brute force risk.
   */
  public record(event: BruteForceEvent): BruteForceResult {
    const key = `${event.ip}:${event.endpoint}`;
    const now = Date.now();

    let window = this.windows.get(key);

    // Expire old window
    if (!window || now - window.windowStartMs > this.config.windowMs) {
      window = this.initWindow(event.ip, event.endpoint, now);
      this.windows.set(key, window);
    }

    // Check if currently locked out
    if (window.lockedUntil && now < window.lockedUntil) {
      return {
        isAttack: true,
        attackType: this.classifyAttack(window, event),
        riskScore: 1.0,
        failureCount: window.failedAttempts,
        windowFailureRate: this.calcFailureRate(window),
        recommendation: 'LOCKOUT',
        lockoutUntil: window.lockedUntil,
        details: `IP ${event.ip} is locked out until ${new Date(window.lockedUntil).toISOString()}`,
      };
    }

    // Record event
    window.events.push(event);
    window.totalAttempts++;
    if (!event.success) window.failedAttempts++;
    if (event.userId) window.uniqueUsers.add(event.userId);

    // Prune old events from window
    window.events = window.events.filter(
      (e) => now - e.timestampMs < this.config.windowMs,
    );

    // Evaluate
    return this.evaluate(window, event, key);
  }

  /**
   * Manually unlock an IP+endpoint combination.
   */
  public unlock(ip: string, endpoint: string): boolean {
    const key = `${ip}:${endpoint}`;
    const window = this.windows.get(key);
    if (!window) return false;
    window.lockedUntil = null;
    window.failedAttempts = 0;
    return true;
  }

  /**
   * Get current window state for an IP+endpoint.
   */
  public getWindow(ip: string, endpoint: string): AttemptWindow | undefined {
    return this.windows.get(`${ip}:${endpoint}`);
  }

  /**
   * Evict expired windows.
   */
  public evictStale(): number {
    const now = Date.now();
    let count = 0;
    for (const [key, window] of this.windows.entries()) {
      if (now - window.windowStartMs > this.config.windowMs * 2 && !window.lockedUntil) {
        this.windows.delete(key);
        count++;
      }
    }
    return count;
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  private evaluate(
    window: AttemptWindow,
    event: BruteForceEvent,
    key: string,
  ): BruteForceResult {
    const failures = window.failedAttempts;
    const failureRate = this.calcFailureRate(window);
    const attackType = this.classifyAttack(window, event);
    const riskScore = this.calcRiskScore(window, failureRate);

    let recommendation: BruteForceResult['recommendation'] = 'ALLOW';
    let lockoutUntil: number | null = null;

    if (failures >= this.config.maxFailuresBeforeLockout || riskScore > 0.9) {
      recommendation = 'LOCKOUT';
      lockoutUntil = Date.now() + this.config.lockoutDurationMs;
      window.lockedUntil = lockoutUntil;
    } else if (failures >= this.config.maxFailuresBeforeThrottle || riskScore > 0.6) {
      recommendation = 'THROTTLE';
    } else if (failures >= this.config.maxFailuresBeforeCaptcha || riskScore > 0.3) {
      recommendation = 'CAPTCHA';
    }

    // Immediate block for stuffing/spray
    if (attackType === 'CREDENTIAL_STUFFING' || attackType === 'PASSWORD_SPRAY') {
      recommendation = 'BLOCK';
    }

    const isAttack = recommendation !== 'ALLOW';

    return {
      isAttack,
      attackType: isAttack ? attackType : null,
      riskScore: parseFloat(riskScore.toFixed(4)),
      failureCount: failures,
      windowFailureRate: parseFloat(failureRate.toFixed(4)),
      recommendation,
      lockoutUntil,
      details: this.buildDetails(window, attackType, riskScore, recommendation),
    };
  }

  private classifyAttack(
    window: AttemptWindow,
    event: BruteForceEvent,
  ): BruteForceAttackType {
    const failureRate = this.calcFailureRate(window);

    // Password spray: one IP hitting many accounts
    if (window.uniqueUsers.size >= this.config.sprayDetectionThreshold) {
      return 'PASSWORD_SPRAY';
    }

    // Credential stuffing: high failure rate with many accounts
    if (
      failureRate >= this.config.stuffingRateThreshold &&
      window.uniqueUsers.size > 2
    ) {
      return 'CREDENTIAL_STUFFING';
    }

    // Account enumeration
    if (
      window.totalAttempts >= this.config.enumDetectionThreshold &&
      event.attemptType === 'enum'
    ) {
      return 'ACCOUNT_ENUMERATION';
    }

    // Type-specific
    switch (event.attemptType) {
      case 'otp': return 'OTP_BRUTEFORCE';
      case 'token': return 'TOKEN_BRUTEFORCE';
      case 'api_key': return 'API_KEY_BRUTEFORCE';
      default: return 'CREDENTIAL_STUFFING';
    }
  }

  private calcFailureRate(window: AttemptWindow): number {
    const elapsed = (Date.now() - window.windowStartMs) / 1_000;
    return elapsed > 0 ? window.failedAttempts / elapsed : 0;
  }

  private calcRiskScore(window: AttemptWindow, failureRate: number): number {
    const failureRatio =
      window.totalAttempts > 0 ? window.failedAttempts / window.totalAttempts : 0;
    const rateFactor = Math.min(failureRate / this.config.stuffingRateThreshold, 1);
    const sprayFactor = Math.min(
      window.uniqueUsers.size / this.config.sprayDetectionThreshold,
      1,
    );
    return Math.min(
      failureRatio * 0.4 + rateFactor * 0.35 + sprayFactor * 0.25,
      1,
    );
  }

  private buildDetails(
    window: AttemptWindow,
    type: BruteForceAttackType,
    risk: number,
    recommendation: string,
  ): string {
    return (
      `[${type}] ${window.failedAttempts}/${window.totalAttempts} failures ` +
      `across ${window.uniqueUsers.size} account(s), risk=${risk.toFixed(2)}, ` +
      `action=${recommendation}`
    );
  }

  private initWindow(
    ip: string,
    endpoint: string,
    now: number,
  ): AttemptWindow {
    return {
      ip,
      endpoint,
      events: [],
      windowStartMs: now,
      totalAttempts: 0,
      failedAttempts: 0,
      uniqueUsers: new Set(),
      lockedUntil: null,
    };
  }
}
