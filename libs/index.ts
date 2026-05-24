/**
 * ASF — Adaptive Shield Firewall
 * libs/index.ts
 * -----------------------------------------------------------------------------
 * Centralized export barrel for ASF internal modules.
 *
 * ✔ Clean architecture
 * ✔ Ordered by domain
 * ✔ Easier tree-shaking
 * ✔ Scalable for monorepo/packages
 * ✔ Production-grade maintainability
 *
 * Usage:
 *   import { DetectionService, RiskScore } from '@asf/libs';
 *
 * Notes:
 * - Keep exports grouped by bounded context.
 * - Prefer explicit exports over wildcard when project scales >100 modules.
 * - Add new modules only inside correct domain section.
 * -----------------------------------------------------------------------------
 */

/* ========================================================================== */
/*  Race Protection                                                           */
/* ========================================================================== */

// Detectors
export * from './race-protection/detectors/temporal-detector';

// Lock System
export * from './race-protection/lock/lock-manager';
export * from './race-protection/lock/redis-lock.service';
export * from './race-protection/lock/transaction-lock';

// Atomic Queue
export * from './race-protection/queue/atomic-queue';
export * from './race-protection/queue/job-handler';
export * from './race-protection/queue/worker';

// Services
export * from './race-protection/services/race-protection.service';

/* ========================================================================== */
/*  Threat Engine                                                             */
/* ========================================================================== */

// Detectors
export * from './threat-engine/detectors/anomaly-detector';
export * from './threat-engine/detectors/behavior-detector';
export * from './threat-engine/detectors/brute-force-detector';
export * from './threat-engine/detectors/race-detector';
export * from './threat-engine/detectors/spam-detector';

// Models
export * from './threat-engine/models/request-pattern';
export * from './threat-engine/models/session-model';

// Scoring
export * from './threat-engine/scoring/ai-score';
export * from './threat-engine/scoring/risk-score';

// Services
export * from './threat-engine/services/detection.service';

/* ========================================================================== */
/*  Fingerprinting                                                            */
/* ========================================================================== */

export * from './fingerprint/behavioral-fingerprint.engine';
export * from './fingerprint/tls-fingerprint.analyzer';

/* ========================================================================== */
/*  Adaptive Intelligence                                                     */
/* ========================================================================== */

export * from './adaptive/threshold-calibrator';

/* ========================================================================== */
/*  Threat Intelligence                                                       */
/* ========================================================================== */

export * from './intelligence/ip-reputation.engine';
export * from './intelligence/threat-correlation.engine';

/* ========================================================================== */
/*  Shared Kernel                                                             */
/* ========================================================================== */

export * from './shared/constants';
export * from './shared/types';
export * from './shared/utils';

/* ========================================================================== */
/*  Future Domains                                                            */
/* ========================================================================== */

/**
 * Reserved structure for future scaling:
 *
 * export * from './sandbox';
 * export * from './telemetry';
 * export * from './ml';
 * export * from './forensics';
 * export * from './honeypot';
 * export * from './runtime';
 */
