/**
 * ASF — Adaptive Shield Firewall
 * Threat Correlation Engine: Cross-detector signal correlation and
 * multi-vector attack campaign detection. Links anomalies across users,
 * IPs, endpoints, and timeframes to identify coordinated threats.
 */

import { clamp, CircularBuffer, TtlMap } from '../shared/utils';
import { ThreatCategory, NormalizedScore, UserId, IpAddress, EndpointPath } from '../shared/types';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface ThreatSignal {
  signalId: string;
  source: string;               // which detector emitted this
  category: ThreatCategory;
  score: NormalizedScore;
  userId?: UserId;
  ip?: IpAddress;
  endpoint?: EndpointPath;
  resourceKey?: string;
  timestampMs: number;
  metadata?: Record<string, unknown>;
}

export interface CorrelatedThreat {
  campaignId: string;
  category: ThreatCategory;
  involvedIps: IpAddress[];
  involvedUsers: UserId[];
  involvedEndpoints: EndpointPath[];
  signalCount: number;
  compositeScore: NormalizedScore;
  firstSeenMs: number;
  lastSeenMs: number;
  isActiveCampaign: boolean;
  confidence: NormalizedScore;
  details: string;
}

export interface CorrelationResult {
  signalId: string;
  correlatedTo: CorrelatedThreat | null;
  isNewCampaign: boolean;
  campaignEscalated: boolean;
  details: string;
}

export interface CorrelationEngineConfig {
  campaignWindowMs: number;         // how long a campaign stays active
  minSignalsForCampaign: number;    // signals needed to form a campaign
  maxCampaigns: number;             // max tracked concurrent campaigns
  ipCorrelationRadius: number;      // signals from same /24 subnet → correlated
  correlationDecay: number;         // EMA decay for campaign score
}

const DEFAULT_CONFIG: CorrelationEngineConfig = {
  campaignWindowMs: 600_000,        // 10-minute campaign windows
  minSignalsForCampaign: 3,
  maxCampaigns: 500,
  ipCorrelationRadius: 24,          // /24 subnet
  correlationDecay: 0.1,
};

let campaignCounter = 0;

// ── Engine ────────────────────────────────────────────────────────────────────

export class ThreatCorrelationEngine {
  private readonly config: CorrelationEngineConfig;
  private readonly campaigns: Map<string, CorrelatedThreat> = new Map();
  private readonly signalBuffer: CircularBuffer<ThreatSignal>;
  // index: ip-prefix → campaign IDs
  private readonly ipIndex: TtlMap<string, Set<string>>;
  // index: userId → campaign IDs
  private readonly userIndex: TtlMap<UserId, Set<string>>;
  // index: endpoint → campaign IDs
  private readonly endpointIndex: TtlMap<EndpointPath, Set<string>>;

  constructor(config: Partial<CorrelationEngineConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.signalBuffer = new CircularBuffer(5000);
    this.ipIndex = new TtlMap(this.config.campaignWindowMs * 2);
    this.userIndex = new TtlMap(this.config.campaignWindowMs * 2);
    this.endpointIndex = new TtlMap(this.config.campaignWindowMs * 2);
  }

  /**
   * Ingest a threat signal and correlate it with existing campaigns.
   */
  public ingest(signal: ThreatSignal): CorrelationResult {
    this.signalBuffer.push(signal);

    // Find candidate campaigns this signal belongs to
    const candidateCampaignIds = this.findCandidateCampaigns(signal);

    if (candidateCampaignIds.length > 0) {
      // Merge signal into best-matching campaign
      const campaignId = this.bestMatchCampaign(candidateCampaignIds, signal);
      const campaign = this.campaigns.get(campaignId)!;
      const escalated = this.mergeToCampaign(campaign, signal);
      this.indexSignal(signal, campaignId);

      return {
        signalId: signal.signalId,
        correlatedTo: campaign,
        isNewCampaign: false,
        campaignEscalated: escalated,
        details: `Correlated to campaign ${campaignId} (${campaign.signalCount} signals, score=${campaign.compositeScore.toFixed(3)})`,
      };
    }

    // Try to form a new campaign from recent buffer
    const recentRelated = this.findRelatedSignals(signal);

    if (recentRelated.length + 1 >= this.config.minSignalsForCampaign) {
      const campaign = this.createCampaign(signal, recentRelated);
      this.campaigns.set(campaign.campaignId, campaign);
      this.indexSignal(signal, campaign.campaignId);
      this.pruneOldCampaigns();

      return {
        signalId: signal.signalId,
        correlatedTo: campaign,
        isNewCampaign: true,
        campaignEscalated: false,
        details: `New campaign ${campaign.campaignId} formed from ${campaign.signalCount} signals`,
      };
    }

    return {
      signalId: signal.signalId,
      correlatedTo: null,
      isNewCampaign: false,
      campaignEscalated: false,
      details: 'Signal recorded — insufficient correlated signals for campaign formation',
    };
  }

  /**
   * Get all currently active campaigns.
   */
  public getActiveCampaigns(): CorrelatedThreat[] {
    const now = Date.now();
    return [...this.campaigns.values()].filter(
      (c) => c.isActiveCampaign && now - c.lastSeenMs < this.config.campaignWindowMs,
    );
  }

  /**
   * Get campaigns involving a specific IP.
   */
  public getCampaignsByIp(ip: IpAddress): CorrelatedThreat[] {
    const prefix = this.ipPrefix(ip);
    const ids = this.ipIndex.get(prefix) ?? new Set();
    return [...ids].map((id) => this.campaigns.get(id)).filter(Boolean) as CorrelatedThreat[];
  }

  /**
   * Get campaign by ID.
   */
  public getCampaign(campaignId: string): CorrelatedThreat | undefined {
    return this.campaigns.get(campaignId);
  }

  /**
   * Stats snapshot.
   */
  public getStats(): {
    totalCampaigns: number;
    activeCampaigns: number;
    totalSignalsBuffered: number;
  } {
    return {
      totalCampaigns: this.campaigns.size,
      activeCampaigns: this.getActiveCampaigns().length,
      totalSignalsBuffered: this.signalBuffer.length,
    };
  }

  // ─── Private ────────────────────────────────────────────────────────────────

  private findCandidateCampaigns(signal: ThreatSignal): string[] {
    const ids = new Set<string>();

    if (signal.ip) {
      const prefix = this.ipPrefix(signal.ip);
      (this.ipIndex.get(prefix) ?? new Set()).forEach((id) => ids.add(id));
    }
    if (signal.userId) {
      (this.userIndex.get(signal.userId) ?? new Set()).forEach((id) => ids.add(id));
    }
    if (signal.endpoint) {
      (this.endpointIndex.get(signal.endpoint) ?? new Set()).forEach((id) => ids.add(id));
    }

    // Filter to active campaigns only
    const now = Date.now();
    return [...ids].filter((id) => {
      const c = this.campaigns.get(id);
      return c && now - c.lastSeenMs < this.config.campaignWindowMs;
    });
  }

  private bestMatchCampaign(candidateIds: string[], signal: ThreatSignal): string {
    // Pick the campaign with matching category and highest score
    const matching = candidateIds
      .map((id) => this.campaigns.get(id)!)
      .filter((c) => c.category === signal.category)
      .sort((a, b) => b.compositeScore - a.compositeScore);

    return (matching[0] ?? this.campaigns.get(candidateIds[0])!).campaignId;
  }

  private mergeToCampaign(campaign: CorrelatedThreat, signal: ThreatSignal): boolean {
    const prevScore = campaign.compositeScore;

    campaign.signalCount++;
    campaign.lastSeenMs = signal.timestampMs;

    if (signal.ip && !campaign.involvedIps.includes(signal.ip)) {
      campaign.involvedIps.push(signal.ip);
    }
    if (signal.userId && !campaign.involvedUsers.includes(signal.userId)) {
      campaign.involvedUsers.push(signal.userId);
    }
    if (signal.endpoint && !campaign.involvedEndpoints.includes(signal.endpoint)) {
      campaign.involvedEndpoints.push(signal.endpoint);
    }

    // EMA update of score
    campaign.compositeScore = clamp(
      campaign.compositeScore * (1 - this.config.correlationDecay) +
      signal.score * this.config.correlationDecay,
    );

    // Recalculate confidence from breadth of involvement
    campaign.confidence = clamp(
      (campaign.involvedIps.length * 0.3 +
       campaign.involvedUsers.length * 0.2 +
       campaign.signalCount / 10) / 3,
    );

    const escalated = campaign.compositeScore - prevScore > 0.1;
    if (escalated) {
      campaign.details = `Campaign escalated: ${campaign.signalCount} signals, ${campaign.involvedIps.length} IPs, score=${campaign.compositeScore.toFixed(3)}`;
    }
    return escalated;
  }

  private findRelatedSignals(signal: ThreatSignal): ThreatSignal[] {
    const now = Date.now();
    const window = this.config.campaignWindowMs;
    const prefix = signal.ip ? this.ipPrefix(signal.ip) : null;

    return this.signalBuffer.toArray().filter((s) => {
      if (now - s.timestampMs > window) return false;
      if (s.signalId === signal.signalId) return false;
      if (s.category !== signal.category) return false;
      const ipMatch = prefix && s.ip && this.ipPrefix(s.ip) === prefix;
      const userMatch = signal.userId && s.userId === signal.userId;
      const endpointMatch = signal.endpoint && s.endpoint === signal.endpoint;
      return ipMatch || userMatch || endpointMatch;
    });
  }

  private createCampaign(pivot: ThreatSignal, related: ThreatSignal[]): CorrelatedThreat {
    const all = [pivot, ...related];
    const id = `campaign_${++campaignCounter}_${Date.now()}`;
    const avgScore = all.reduce((a, s) => a + s.score, 0) / all.length;

    return {
      campaignId: id,
      category: pivot.category,
      involvedIps: [...new Set(all.map((s) => s.ip).filter(Boolean) as IpAddress[])],
      involvedUsers: [...new Set(all.map((s) => s.userId).filter(Boolean) as UserId[])],
      involvedEndpoints: [...new Set(all.map((s) => s.endpoint).filter(Boolean) as EndpointPath[])],
      signalCount: all.length,
      compositeScore: clamp(avgScore),
      firstSeenMs: Math.min(...all.map((s) => s.timestampMs)),
      lastSeenMs: Math.max(...all.map((s) => s.timestampMs)),
      isActiveCampaign: true,
      confidence: clamp(all.length / (this.config.minSignalsForCampaign * 2)),
      details: `Campaign ${id}: ${pivot.category}, ${all.length} signals correlated`,
    };
  }

  private indexSignal(signal: ThreatSignal, campaignId: string): void {
    if (signal.ip) {
      const prefix = this.ipPrefix(signal.ip);
      const s = this.ipIndex.get(prefix) ?? new Set();
      s.add(campaignId);
      this.ipIndex.set(prefix, s);
    }
    if (signal.userId) {
      const s = this.userIndex.get(signal.userId) ?? new Set();
      s.add(campaignId);
      this.userIndex.set(signal.userId, s);
    }
    if (signal.endpoint) {
      const s = this.endpointIndex.get(signal.endpoint) ?? new Set();
      s.add(campaignId);
      this.endpointIndex.set(signal.endpoint, s);
    }
  }

  private pruneOldCampaigns(): void {
    if (this.campaigns.size <= this.config.maxCampaigns) return;
    const now = Date.now();
    for (const [id, c] of this.campaigns.entries()) {
      if (now - c.lastSeenMs > this.config.campaignWindowMs * 2) {
        this.campaigns.delete(id);
        if (this.campaigns.size <= this.config.maxCampaigns) break;
      }
    }
  }

  private ipPrefix(ip: IpAddress): string {
    return ip.split('.').slice(0, 3).join('.');
  }
}
