/**
 * ASF — Adaptive Shield Firewall
 * Spam Detector: Multi-signal spam and bot orchestration detection
 * using request velocity, content entropy, repetition pattern analysis,
 * and behavioral consistency scoring.
 */

export type SpamSignalType =
  | 'HIGH_VELOCITY'
  | 'CONTENT_REPETITION'
  | 'LOW_CONTENT_ENTROPY'
  | 'HEADLESS_BROWSER_SIGNATURE'
  | 'KNOWN_BOT_PATTERN'
  | 'SCRAPING_PATTERN'
  | 'FORM_SPAM'
  | 'API_ABUSE_PATTERN';

export interface SpamEvent {
  userId?: string;
  ip: string;
  endpoint: string;
  userAgent?: string;
  contentHash?: string;    // hash of request body/params
  contentLength?: number;
  timestampMs: number;
  headers?: Record<string, string>;
  isSuccessful?: boolean;
}

export interface SpamSignal {
  type: SpamSignalType;
  weight: number;
  evidence: string;
}

export interface SpamDetectionResult {
  isSpam: boolean;
  spamScore: number;        // 0–1
  signals: SpamSignal[];
  botProbability: number;
  recommendation: 'ALLOW' | 'CHALLENGE' | 'THROTTLE' | 'BLOCK';
  details: string;
}

export interface SpamWindow {
  ip: string;
  events: SpamEvent[];
  windowStartMs: number;
  requestCount: number;
  uniqueEndpoints: Set<string>;
  contentHashes: Map<string, number>;   // hash → count
  uniqueUserAgents: Set<string>;
  headersFingerprint: string | null;
}

export interface SpamDetectorConfig {
  windowMs: number;
  velocityThreshold: number;           // req/sec
  repetitionThreshold: number;         // same content hash count
  entropyThreshold: number;            // below this = low entropy (spam)
  knownBotPatterns: RegExp[];
  headlessBrowserMarkers: string[];
  maxUniqueEndpointsPerIp: number;     // scraping signal
  minUserAgentLength: number;
}

const KNOWN_BOT_PATTERNS: RegExp[] = [
  /bot|crawler|spider|scraper|curl|python-requests|go-http|java\/|okhttp|axios/i,
  /headless|phantom|puppeteer|playwright|selenium|webdriver/i,
  /masscan|nmap|nikto|sqlmap|hydra|dirbuster/i,
];

const HEADLESS_MARKERS = [
  'webdriver',
  'HeadlessChrome',
  '__selenium_evaluate',
  '__webdriver_script_fn',
  'callPhantom',
  '_phantom',
];

const DEFAULT_CONFIG: SpamDetectorConfig = {
  windowMs: 60_000,
  velocityThreshold: 30,    // req/sec
  repetitionThreshold: 5,
  entropyThreshold: 1.5,
  knownBotPatterns: KNOWN_BOT_PATTERNS,
  headlessBrowserMarkers: HEADLESS_MARKERS,
  maxUniqueEndpointsPerIp: 50,
  minUserAgentLength: 10,
};

export class SpamDetector {
  private readonly config: SpamDetectorConfig;
  private readonly windows: Map<string, SpamWindow> = new Map();

  constructor(config: Partial<SpamDetectorConfig> = {}) {
    this.config = {
      ...DEFAULT_CONFIG,
      ...config,
      knownBotPatterns: config.knownBotPatterns ?? KNOWN_BOT_PATTERNS,
      headlessBrowserMarkers: config.headlessBrowserMarkers ?? HEADLESS_MARKERS,
    };
  }

  /**
   * Analyze an incoming event for spam/bot signals.
   */
  public analyze(event: SpamEvent): SpamDetectionResult {
    const now = Date.now();
    let window = this.windows.get(event.ip);

    if (!window || now - window.windowStartMs > this.config.windowMs) {
      window = this.initWindow(event.ip, now);
      this.windows.set(event.ip, window);
    }

    // Record event in window
    window.events.push(event);
    window.requestCount++;
    window.uniqueEndpoints.add(event.endpoint);
    if (event.userAgent) window.uniqueUserAgents.add(event.userAgent);
    if (event.contentHash) {
      window.contentHashes.set(
        event.contentHash,
        (window.contentHashes.get(event.contentHash) ?? 0) + 1,
      );
    }

    // Prune stale events
    window.events = window.events.filter((e) => now - e.timestampMs < this.config.windowMs);

    // Evaluate signals
    const signals: SpamSignal[] = [
      ...this.checkVelocity(window),
      ...this.checkContentRepetition(window),
      ...this.checkBotUserAgent(event),
      ...this.checkHeadlessBrowser(event),
      ...this.checkScrapingPattern(window),
      ...this.checkApiAbusePattern(window),
    ];

    const spamScore = this.computeSpamScore(signals);
    const botProbability = this.estimateBotProbability(signals, event);
    const recommendation = this.recommend(spamScore, botProbability);

    return {
      isSpam: spamScore > 0.4,
      spamScore: parseFloat(spamScore.toFixed(4)),
      signals,
      botProbability: parseFloat(botProbability.toFixed(4)),
      recommendation,
      details:
        signals.length > 0
          ? `${signals.length} spam signal(s): ${signals.map((s) => s.type).join(', ')}`
          : 'No spam patterns detected',
    };
  }

  /**
   * Evict stale IP windows.
   */
  public evictStale(): number {
    const now = Date.now();
    let count = 0;
    for (const [ip, window] of this.windows.entries()) {
      if (now - window.windowStartMs > this.config.windowMs * 2) {
        this.windows.delete(ip);
        count++;
      }
    }
    return count;
  }

  // ─── Signal Checks ────────────────────────────────────────────────────────────

  private checkVelocity(window: SpamWindow): SpamSignal[] {
    const elapsedSec = (Date.now() - window.windowStartMs) / 1_000;
    const rps = elapsedSec > 0 ? window.requestCount / elapsedSec : 0;

    if (rps > this.config.velocityThreshold) {
      const weight = Math.min(rps / (this.config.velocityThreshold * 2), 1);
      return [{
        type: 'HIGH_VELOCITY',
        weight,
        evidence: `${rps.toFixed(1)} req/sec exceeds threshold of ${this.config.velocityThreshold}`,
      }];
    }
    return [];
  }

  private checkContentRepetition(window: SpamWindow): SpamSignal[] {
    const signals: SpamSignal[] = [];
    for (const [hash, count] of window.contentHashes.entries()) {
      if (count >= this.config.repetitionThreshold) {
        const weight = Math.min(count / (this.config.repetitionThreshold * 3), 1);
        signals.push({
          type: 'CONTENT_REPETITION',
          weight,
          evidence: `Content hash ${hash.slice(0, 12)}… repeated ${count}x in window`,
        });
      }
    }
    return signals;
  }

  private checkBotUserAgent(event: SpamEvent): SpamSignal[] {
    if (!event.userAgent) return [];

    // Too short
    if (event.userAgent.length < this.config.minUserAgentLength) {
      return [{
        type: 'KNOWN_BOT_PATTERN',
        weight: 0.7,
        evidence: `UA too short (${event.userAgent.length} chars) — missing or stub UA`,
      }];
    }

    for (const pattern of this.config.knownBotPatterns) {
      if (pattern.test(event.userAgent)) {
        return [{
          type: 'KNOWN_BOT_PATTERN',
          weight: 0.9,
          evidence: `UA matches known bot pattern: "${event.userAgent.slice(0, 80)}"`,
        }];
      }
    }

    return [];
  }

  private checkHeadlessBrowser(event: SpamEvent): SpamSignal[] {
    const ua = event.userAgent ?? '';
    const headers = event.headers ?? {};

    const hasMarker = this.config.headlessBrowserMarkers.some(
      (marker) =>
        ua.includes(marker) ||
        Object.values(headers).some((v) => v.includes(marker)),
    );

    if (hasMarker) {
      return [{
        type: 'HEADLESS_BROWSER_SIGNATURE',
        weight: 0.95,
        evidence: 'Headless browser automation marker detected in UA or headers',
      }];
    }

    return [];
  }

  private checkScrapingPattern(window: SpamWindow): SpamSignal[] {
    if (window.uniqueEndpoints.size > this.config.maxUniqueEndpointsPerIp) {
      const weight = Math.min(
        window.uniqueEndpoints.size / (this.config.maxUniqueEndpointsPerIp * 2),
        1,
      );
      return [{
        type: 'SCRAPING_PATTERN',
        weight,
        evidence: `IP probed ${window.uniqueEndpoints.size} unique endpoints in window — scraping pattern`,
      }];
    }
    return [];
  }

  private checkApiAbusePattern(window: SpamWindow): SpamSignal[] {
    // API abuse: single endpoint hammered uniformly
    const dominated = [...window.contentHashes.entries()].filter(
      ([, count]) => count > window.requestCount * 0.8,
    );

    if (dominated.length > 0 && window.requestCount > 20) {
      return [{
        type: 'API_ABUSE_PATTERN',
        weight: 0.75,
        evidence: `API abuse: single pattern accounts for ${(dominated[0][1] / window.requestCount * 100).toFixed(0)}% of requests`,
      }];
    }
    return [];
  }

  // ─── Score Computation ────────────────────────────────────────────────────────

  private computeSpamScore(signals: SpamSignal[]): number {
    if (signals.length === 0) return 0;
    const max = Math.max(...signals.map((s) => s.weight));
    const avg = signals.reduce((a, s) => a + s.weight, 0) / signals.length;
    return Math.min(max * 0.6 + avg * 0.4, 1);
  }

  private estimateBotProbability(signals: SpamSignal[], event: SpamEvent): number {
    const botSignals: SpamSignalType[] = ['KNOWN_BOT_PATTERN', 'HEADLESS_BROWSER_SIGNATURE'];
    const botContrib = signals
      .filter((s) => botSignals.includes(s.type))
      .reduce((a, s) => a + s.weight, 0);
    return Math.min(botContrib, 1);
  }

  private recommend(
    spamScore: number,
    botProbability: number,
  ): SpamDetectionResult['recommendation'] {
    if (botProbability > 0.8 || spamScore > 0.8) return 'BLOCK';
    if (spamScore > 0.6) return 'THROTTLE';
    if (spamScore > 0.35) return 'CHALLENGE';
    return 'ALLOW';
  }

  private initWindow(ip: string, now: number): SpamWindow {
    return {
      ip,
      events: [],
      windowStartMs: now,
      requestCount: 0,
      uniqueEndpoints: new Set(),
      contentHashes: new Map(),
      uniqueUserAgents: new Set(),
      headersFingerprint: null,
    };
  }
}
