/**
 * ASF — Adaptive Shield Firewall
 * IP Reputation Engine: Real-time IP threat intelligence with VPN/Tor/datacenter
 * detection, abuse score tracking, and distributed reputation aggregation.
 * In production: integrates with AbuseIPDB, MaxMind, Cloudflare, and internal feeds.
 */

import { clamp, TtlMap, CircularBuffer } from '../shared/utils';
import { NormalizedScore, IpAddress, GeoCoord } from '../shared/types';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface IpReputationRecord {
  ip: IpAddress;
  abuseScore: NormalizedScore;         // 0 = clean, 1 = highly malicious
  isVpn: boolean;
  isTor: boolean;
  isDatacenter: boolean;
  isProxy: boolean;
  isKnownMalicious: boolean;
  asnName?: string;
  asnNumber?: number;
  countryCode?: string;
  geo?: GeoCoord;
  categories: IpThreatCategory[];
  firstSeenMs: number;
  lastSeenMs: number;
  reportCount: number;
  localAbuseEvents: AbuseEvent[];
}

export type IpThreatCategory =
  | 'SPAM'
  | 'BRUTE_FORCE'
  | 'DDOS'
  | 'SCANNING'
  | 'PHISHING'
  | 'MALWARE'
  | 'BOTNET'
  | 'EXPLOIT';

export interface AbuseEvent {
  category: IpThreatCategory;
  score: NormalizedScore;
  endpoint?: string;
  timestampMs: number;
}

export interface IpLookupResult {
  ip: IpAddress;
  record: IpReputationRecord;
  compositeScore: NormalizedScore;
  isBlacklisted: boolean;
  isWhitelisted: boolean;
  recommendation: 'ALLOW' | 'MONITOR' | 'CHALLENGE' | 'BLOCK';
  details: string;
}

export interface ReputationEngineConfig {
  localEventTtlMs: number;
  maxLocalEventsPerIp: number;
  whitelistCidrs: string[];
  blacklistCidrs: string[];
  vpnWeight: number;
  torWeight: number;
  datacenterWeight: number;
  abuseScoreWeight: number;
  localEventWeight: number;
}

const DEFAULT_CONFIG: ReputationEngineConfig = {
  localEventTtlMs: 3_600_000,
  maxLocalEventsPerIp: 100,
  whitelistCidrs: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
  blacklistCidrs: [],
  vpnWeight: 0.15,
  torWeight: 0.40,
  datacenterWeight: 0.10,
  abuseScoreWeight: 0.60,
  localEventWeight: 0.25,
};

// ── Engine ────────────────────────────────────────────────────────────────────

export class IpReputationEngine {
  private readonly config: ReputationEngineConfig;
  private readonly records: TtlMap<IpAddress, IpReputationRecord>;
  private readonly whitelist: Set<string>;
  private readonly blacklist: Set<string>;
  private readonly recentBlocks: CircularBuffer<{ ip: IpAddress; timestampMs: number }>;

  constructor(config: Partial<ReputationEngineConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.records = new TtlMap(this.config.localEventTtlMs * 2);
    this.whitelist = new Set(this.config.whitelistCidrs);
    this.blacklist = new Set(this.config.blacklistCidrs);
    this.recentBlocks = new CircularBuffer(1000);
  }

  /**
   * Look up the reputation of an IP address.
   * Uses cached data if available; returns a neutral record for unknown IPs.
   */
  public lookup(ip: IpAddress): IpLookupResult {
    const isWhitelisted = this.isWhitelisted(ip);
    if (isWhitelisted) {
      return this.buildResult(ip, this.neutralRecord(ip), 0, false, true);
    }

    const isBlacklisted = this.isBlacklisted(ip);
    const record = this.records.get(ip) ?? this.neutralRecord(ip);
    const compositeScore = this.computeCompositeScore(record);

    return this.buildResult(ip, record, compositeScore, isBlacklisted, false);
  }

  /**
   * Ingest an abuse event for an IP (from local detection pipeline).
   */
  public reportAbuse(
    ip: IpAddress,
    category: IpThreatCategory,
    score: NormalizedScore,
    endpoint?: string,
  ): void {
    const record = this.records.get(ip) ?? this.neutralRecord(ip);

    const event: AbuseEvent = {
      category,
      score,
      endpoint,
      timestampMs: Date.now(),
    };

    record.localAbuseEvents.push(event);
    if (record.localAbuseEvents.length > this.config.maxLocalEventsPerIp) {
      record.localAbuseEvents.shift();
    }

    if (!record.categories.includes(category)) record.categories.push(category);
    record.reportCount++;
    record.lastSeenMs = Date.now();

    // Elevate abuse score based on local events
    const localScore = this.calcLocalAbuseScore(record);
    record.abuseScore = clamp(record.abuseScore * 0.7 + localScore * 0.3);

    this.records.set(ip, record);
  }

  /**
   * Ingest external reputation data (from AbuseIPDB, MaxMind, etc.)
   */
  public ingestExternal(
    ip: IpAddress,
    data: Partial<Omit<IpReputationRecord, 'ip' | 'localAbuseEvents' | 'reportCount'>>,
  ): void {
    const record = this.records.get(ip) ?? this.neutralRecord(ip);
    Object.assign(record, data);
    record.lastSeenMs = Date.now();
    this.records.set(ip, record);
  }

  /**
   * Manually add IP to the local blacklist.
   */
  public blacklistIp(ip: IpAddress, reason?: string): void {
    this.blacklist.add(ip);
    this.reportAbuse(ip, 'MALWARE', 1.0);
    this.recentBlocks.push({ ip, timestampMs: Date.now() });
  }

  /**
   * Remove IP from local blacklist.
   */
  public unblacklistIp(ip: IpAddress): boolean {
    return this.blacklist.delete(ip);
  }

  /**
   * Add IP to whitelist (bypasses all reputation checks).
   */
  public whitelistIp(ip: IpAddress): void {
    this.whitelist.add(ip);
  }

  /**
   * Get recent IPs that triggered blocks.
   */
  public getRecentBlocks(limit = 50): Array<{ ip: IpAddress; timestampMs: number }> {
    return this.recentBlocks.toArray().slice(-limit);
  }

  /**
   * Get count of unique IPs seen in the last window.
   */
  public getStats(): { tracked: number; blacklisted: number; whitelisted: number } {
    return {
      tracked: this.records.size,
      blacklisted: this.blacklist.size,
      whitelisted: this.whitelist.size,
    };
  }

  // ─── Private ────────────────────────────────────────────────────────────────

  private computeCompositeScore(record: IpReputationRecord): NormalizedScore {
    const { vpnWeight, torWeight, datacenterWeight, abuseScoreWeight, localEventWeight } = this.config;

    const infraScore =
      (record.isTor ? torWeight : 0) +
      (record.isVpn ? vpnWeight : 0) +
      (record.isDatacenter ? datacenterWeight : 0) +
      (record.isProxy ? vpnWeight * 0.5 : 0);

    const localScore = this.calcLocalAbuseScore(record);

    return clamp(
      record.abuseScore * abuseScoreWeight +
      localScore * localEventWeight +
      infraScore,
    );
  }

  private calcLocalAbuseScore(record: IpReputationRecord): NormalizedScore {
    if (record.localAbuseEvents.length === 0) return 0;
    const now = Date.now();
    const recent = record.localAbuseEvents.filter(
      (e) => now - e.timestampMs < this.config.localEventTtlMs,
    );
    if (recent.length === 0) return 0;
    const avgScore = recent.reduce((a, e) => a + e.score, 0) / recent.length;
    const volumeBoost = Math.min(recent.length / 20, 0.3);
    return clamp(avgScore + volumeBoost);
  }

  private buildResult(
    ip: IpAddress,
    record: IpReputationRecord,
    compositeScore: NormalizedScore,
    isBlacklisted: boolean,
    isWhitelisted: boolean,
  ): IpLookupResult {
    let recommendation: IpLookupResult['recommendation'];

    if (isWhitelisted) {
      recommendation = 'ALLOW';
    } else if (isBlacklisted || record.isKnownMalicious || compositeScore >= 0.85) {
      recommendation = 'BLOCK';
    } else if (record.isTor || compositeScore >= 0.55) {
      recommendation = 'CHALLENGE';
    } else if (record.isVpn || record.isDatacenter || compositeScore >= 0.30) {
      recommendation = 'MONITOR';
    } else {
      recommendation = 'ALLOW';
    }

    const flags = [
      record.isVpn && 'VPN',
      record.isTor && 'TOR',
      record.isDatacenter && 'DATACENTER',
      record.isProxy && 'PROXY',
      record.isKnownMalicious && 'KNOWN_MALICIOUS',
      isBlacklisted && 'BLACKLISTED',
    ].filter(Boolean).join(', ');

    return {
      ip,
      record,
      compositeScore: parseFloat(compositeScore.toFixed(4)),
      isBlacklisted,
      isWhitelisted,
      recommendation,
      details: `IP=${ip} score=${compositeScore.toFixed(3)} flags=[${flags || 'none'}] action=${recommendation}`,
    };
  }

  private neutralRecord(ip: IpAddress): IpReputationRecord {
    return {
      ip,
      abuseScore: 0,
      isVpn: false,
      isTor: false,
      isDatacenter: false,
      isProxy: false,
      isKnownMalicious: false,
      categories: [],
      firstSeenMs: Date.now(),
      lastSeenMs: Date.now(),
      reportCount: 0,
      localAbuseEvents: [],
    };
  }

  private isWhitelisted(ip: IpAddress): boolean {
    if (this.whitelist.has(ip)) return true;
    return this.matchesCidrList(ip, [...this.config.whitelistCidrs]);
  }

  private isBlacklisted(ip: IpAddress): boolean {
    if (this.blacklist.has(ip)) return true;
    return this.matchesCidrList(ip, [...this.config.blacklistCidrs]);
  }

  private matchesCidrList(ip: string, cidrs: string[]): boolean {
    // Simplified: exact match or /8, /16, /24 prefix matching
    const parts = ip.split('.');
    return cidrs.some((cidr) => {
      const [base, bits] = cidr.split('/');
      const baseParts = base.split('.');
      const prefixLen = parseInt(bits ?? '32', 10);
      const octetsToCheck = Math.floor(prefixLen / 8);
      return baseParts.slice(0, octetsToCheck).every((b, i) => b === parts[i]);
    });
  }
}
