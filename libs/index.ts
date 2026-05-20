/**
 * ASF — Adaptive Shield Firewall
 * libs/index.ts — Central export barrel.
 * Import everything from '@asf/libs' or individual sub-paths.
 */

// ── Race Protection ───────────────────────────────────────────────────────────
export * from './race-protection/detectors/temporal-detector';
export * from './race-protection/lock/lock-manager';
export * from './race-protection/lock/redis-lock.service';
export * from './race-protection/lock/transaction-lock';
export * from './race-protection/queue/atomic-queue';
export * from './race-protection/queue/job-handler';
export * from './race-protection/queue/worker';
export * from './race-protection/services/race-protection.service';

// ── Threat Engine ─────────────────────────────────────────────────────────────
export * from './threat-engine/detectors/anomaly-detector';
export * from './threat-engine/detectors/behavior-detector';
export * from './threat-engine/detectors/brute-force-detector';
export * from './threat-engine/detectors/race-detector';
export * from './threat-engine/detectors/spam-detector';
export * from './threat-engine/models/request-pattern';
export * from './threat-engine/models/session-model';
export * from './threat-engine/scoring/ai-score';
export * from './threat-engine/scoring/risk-score';
export * from './threat-engine/services/detection.service';

// ── Fingerprinting ────────────────────────────────────────────────────────────
export * from './fingerprint/behavioral-fingerprint.engine';
export * from './fingerprint/tls-fingerprint.analyzer';

// ── Adaptive ──────────────────────────────────────────────────────────────────
export * from './adaptive/threshold-calibrator';

// ── Intelligence ──────────────────────────────────────────────────────────────
export * from './intelligence/ip-reputation.engine';
export * from './intelligence/threat-correlation.engine';

// ── Shared ────────────────────────────────────────────────────────────────────
export * from './shared/types';
export * from './shared/constants';
export * from './shared/utils';
