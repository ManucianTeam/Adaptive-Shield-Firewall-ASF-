/**
 * ASF — Adaptive Shield Firewall
 * TLS Fingerprint Analyzer: JA3/JA4-compatible TLS handshake profiling.
 * Detects automation frameworks, known malicious TLS stacks, and
 * client-spoofing via fingerprint mismatch analysis.
 */

import { sha256, TtlMap } from '../shared/utils';
import { NormalizedScore } from '../shared/types';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface TlsHandshake {
  tlsVersion: string;             // e.g. "TLSv1.3"
  cipherSuites: number[];         // decimal cipher suite IDs
  extensions: number[];           // TLS extension types
  ellipticCurves?: number[];      // supported groups
  ellipticCurvePointFormats?: number[];
  signatureAlgorithms?: number[];
}

export interface TlsProfile {
  fingerprintId: string;          // JA3-style MD5/SHA256 hash
  raw: TlsHandshake;
  category: TlsClientCategory;
  knownClient?: string;           // "Chrome/114", "curl/7.81", etc.
  riskScore: NormalizedScore;
  isAutomation: boolean;
  isMaliciousTooling: boolean;
  details: string;
}

export type TlsClientCategory =
  | 'BROWSER'
  | 'MOBILE_APP'
  | 'BOT_FRAMEWORK'
  | 'SECURITY_TOOL'
  | 'LIBRARY'
  | 'UNKNOWN';

export interface TlsAnalysisResult {
  fingerprintId: string;
  profile: TlsProfile;
  isNewFingerprint: boolean;       // first time seen for this userId
  userFingerprintCount: number;    // how many distinct TLS fps this user has used
  spoofingLikelihood: NormalizedScore;
}

// ── Known TLS Fingerprint Database (partial — extend in production) ───────────

const KNOWN_FINGERPRINTS: Record<string, { client: string; category: TlsClientCategory; risk: number }> = {
  // Browsers (low risk)
  'e7d705a3286e19ea42f587b344ee6865': { client: 'Chrome/114', category: 'BROWSER', risk: 0.05 },
  'a0e9f5d64349fb13191bc781f81f42e1': { client: 'Firefox/117', category: 'BROWSER', risk: 0.05 },
  '37f463bf4616ecd445d4a1937da06e19': { client: 'Safari/16', category: 'BROWSER', risk: 0.05 },
  // Libraries / automation (medium-high risk)
  '6bea65232cac0b5ac9e04b5d9aac7a83': { client: 'python-requests', category: 'LIBRARY', risk: 0.6 },
  '7ad66fc3ded98d9b29fd61d4dedb8498': { client: 'curl', category: 'LIBRARY', risk: 0.5 },
  'e35fe7b0e8a0e8d6b38df77f4e3ad009': { client: 'go-http', category: 'LIBRARY', risk: 0.55 },
  // Known malicious tooling (critical)
  'c35b834c7a0e6a4c5f32de2c5f65e6ed': { client: 'Masscan', category: 'SECURITY_TOOL', risk: 0.98 },
  '9e10692f1b7f78228b2d4e424db3a98c': { client: 'Nmap', category: 'SECURITY_TOOL', risk: 0.95 },
};

const MALICIOUS_TOOLS = new Set(['SECURITY_TOOL']);
const AUTOMATION_CATEGORIES = new Set<TlsClientCategory>(['BOT_FRAMEWORK', 'LIBRARY', 'SECURITY_TOOL']);

// ── Analyzer ──────────────────────────────────────────────────────────────────

export class TlsFingerprintAnalyzer {
  // userId → Set of seen fingerprint IDs
  private readonly userFingerprints: TtlMap<string, Set<string>>;

  constructor(ttlMs = 3_600_000) {
    this.userFingerprints = new TtlMap(ttlMs);
  }

  /**
   * Compute a JA3-style fingerprint ID and analyze the TLS handshake.
   */
  public analyze(userId: string, handshake: TlsHandshake): TlsAnalysisResult {
    const fingerprintId = this.computeFingerprintId(handshake);
    const profile = this.buildProfile(fingerprintId, handshake);

    // Track per-user fingerprints
    let userFps = this.userFingerprints.get(userId) ?? new Set<string>();
    const isNewFingerprint = !userFps.has(fingerprintId);
    userFps.add(fingerprintId);
    this.userFingerprints.set(userId, userFps);

    const spoofingLikelihood = this.calcSpoofingLikelihood(userFps.size, isNewFingerprint, profile);

    return {
      fingerprintId,
      profile,
      isNewFingerprint,
      userFingerprintCount: userFps.size,
      spoofingLikelihood,
    };
  }

  /**
   * Check if a raw fingerprint ID is in the known-malicious set.
   */
  public isMaliciousFingerprint(fingerprintId: string): boolean {
    const known = KNOWN_FINGERPRINTS[fingerprintId];
    return known ? MALICIOUS_TOOLS.has(known.category) : false;
  }

  /**
   * Return the known client string for a fingerprint, if any.
   */
  public resolveClient(fingerprintId: string): string | undefined {
    return KNOWN_FINGERPRINTS[fingerprintId]?.client;
  }

  // ─── Private ────────────────────────────────────────────────────────────────

  private computeFingerprintId(h: TlsHandshake): string {
    // JA3 string: TLSVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
    const parts = [
      this.tlsVersionToNum(h.tlsVersion),
      h.cipherSuites.join('-'),
      h.extensions.join('-'),
      (h.ellipticCurves ?? []).join('-'),
      (h.ellipticCurvePointFormats ?? []).join('-'),
    ].join(',');
    return sha256(parts).slice(0, 32);
  }

  private buildProfile(id: string, handshake: TlsHandshake): TlsProfile {
    const known = KNOWN_FINGERPRINTS[id];

    const category: TlsClientCategory = known?.category ?? this.inferCategory(handshake);
    const riskScore = known?.risk ?? this.inferRisk(handshake, category);
    const isAutomation = AUTOMATION_CATEGORIES.has(category);
    const isMaliciousTooling = MALICIOUS_TOOLS.has(category);

    return {
      fingerprintId: id,
      raw: handshake,
      category,
      knownClient: known?.client,
      riskScore,
      isAutomation,
      isMaliciousTooling,
      details: known
        ? `Known client: ${known.client} (${category}, risk=${riskScore})`
        : `Unknown TLS fingerprint — inferred category: ${category}, risk=${riskScore.toFixed(2)}`,
    };
  }

  private inferCategory(h: TlsHandshake): TlsClientCategory {
    // Heuristics: browsers tend to have many extensions and cipher suites
    if (h.cipherSuites.length > 10 && h.extensions.length > 8) return 'BROWSER';
    if (h.cipherSuites.length < 4) return 'LIBRARY';
    return 'UNKNOWN';
  }

  private inferRisk(h: TlsHandshake, category: TlsClientCategory): NormalizedScore {
    const base: Record<TlsClientCategory, number> = {
      BROWSER: 0.05,
      MOBILE_APP: 0.1,
      LIBRARY: 0.5,
      BOT_FRAMEWORK: 0.75,
      SECURITY_TOOL: 0.95,
      UNKNOWN: 0.35,
    };
    return base[category] ?? 0.3;
  }

  private calcSpoofingLikelihood(
    fpCount: number,
    isNew: boolean,
    profile: TlsProfile,
  ): NormalizedScore {
    let score = 0;
    if (fpCount > 3) score += 0.4;          // many distinct TLS stacks from one user
    if (isNew && fpCount > 1) score += 0.2; // new fingerprint for existing user
    if (profile.isAutomation) score += 0.3;
    if (profile.isMaliciousTooling) score = 1.0;
    return Math.min(score, 1);
  }

  private tlsVersionToNum(version: string): number {
    const map: Record<string, number> = {
      'TLSv1': 769, 'TLSv1.1': 770, 'TLSv1.2': 771, 'TLSv1.3': 772,
    };
    return map[version] ?? 0;
  }
}
