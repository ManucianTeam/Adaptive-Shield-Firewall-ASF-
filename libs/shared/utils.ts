/**
 * ASF — Adaptive Shield Firewall
 * Shared Utilities: Pure math, entropy, cryptography, and data-structure
 * helpers used across all lib modules. No external dependencies.
 */

import { createHash, randomBytes } from 'crypto';

// ── Entropy & Statistics ──────────────────────────────────────────────────────

/**
 * Shannon entropy of a frequency distribution, normalized to [0, 1].
 * Input: raw counts (e.g. [10, 5, 3, 2]).
 */
export function shannonEntropy(counts: number[]): number {
  const total = counts.reduce((a, b) => a + b, 0);
  if (total === 0 || counts.length === 0) return 0;
  const probs = counts.map((c) => c / total);
  const raw = -probs.reduce((acc, p) => (p > 0 ? acc + p * Math.log2(p) : acc), 0);
  const maxEntropy = Math.log2(counts.length);
  return maxEntropy > 0 ? raw / maxEntropy : 0;
}

/**
 * Welford online mean & variance (single-pass, numerically stable).
 */
export function welford(values: number[]): { mean: number; variance: number; stdDev: number } {
  let mean = 0;
  let m2 = 0;
  let count = 0;
  for (const v of values) {
    count++;
    const delta = v - mean;
    mean += delta / count;
    m2 += delta * (v - mean);
  }
  const variance = count > 1 ? m2 / (count - 1) : 0;
  return { mean, variance, stdDev: Math.sqrt(variance) };
}

/**
 * Coefficient of variation (stdDev / mean). Returns 0 if mean is 0.
 */
export function coefficientOfVariation(values: number[]): number {
  const { mean, stdDev } = welford(values);
  return mean === 0 ? 0 : stdDev / mean;
}

/**
 * Z-score for a value given a mean and standard deviation.
 */
export function zscore(value: number, mean: number, stdDev: number): number {
  return stdDev === 0 ? 0 : (value - mean) / stdDev;
}

/**
 * Sigmoid activation function — maps any real to (0, 1).
 */
export function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

/**
 * Exponential Moving Average update.
 */
export function ema(prev: number, current: number, alpha: number): number {
  return (1 - alpha) * prev + alpha * current;
}

/**
 * Clamp a value to [min, max].
 */
export function clamp(value: number, min = 0, max = 1): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Linear interpolation between a and b by t ∈ [0,1].
 */
export function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * clamp(t);
}

/**
 * Weighted dot product of two equal-length vectors.
 */
export function weightedDot(values: number[], weights: number[]): number {
  return values.reduce((acc, v, i) => acc + v * (weights[i] ?? 0), 0);
}

// ── Geo Math ──────────────────────────────────────────────────────────────────

/**
 * Haversine great-circle distance in kilometers.
 */
export function haversineKm(
  lat1: number, lon1: number,
  lat2: number, lon2: number,
): number {
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function toRad(deg: number): number {
  return (deg * Math.PI) / 180;
}

// ── String & Fingerprinting ───────────────────────────────────────────────────

/**
 * Bigram Sørensen–Dice coefficient similarity (0–1) between two strings.
 */
export function bigramSimilarity(a: string, b: string): number {
  const bg = (s: string): Set<string> => {
    const set = new Set<string>();
    for (let i = 0; i < s.length - 1; i++) set.add(s.slice(i, i + 2));
    return set;
  };
  const bgA = bg(a);
  const bgB = bg(b);
  const intersection = [...bgA].filter((x) => bgB.has(x)).length;
  return bgA.size + bgB.size === 0 ? 0 : (2 * intersection) / (bgA.size + bgB.size);
}

/**
 * SHA-256 hash of a string, returned as hex.
 */
export function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Generate a cryptographically secure random hex token of `byteLength` bytes.
 */
export function secureToken(byteLength = 20): string {
  return randomBytes(byteLength).toString('hex');
}

/**
 * Statistical mode (most frequent value) of an array.
 * Returns undefined for empty arrays.
 */
export function mode<T>(arr: T[]): T | undefined {
  if (arr.length === 0) return undefined;
  const freq = new Map<T, number>();
  for (const v of arr) freq.set(v, (freq.get(v) ?? 0) + 1);
  let maxCount = 0;
  let result: T = arr[0];
  for (const [v, count] of freq) {
    if (count > maxCount) { maxCount = count; result = v; }
  }
  return result;
}

// ── Time Utilities ────────────────────────────────────────────────────────────

/** Returns a Promise that resolves after `ms` milliseconds. */
export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Exponential backoff delay: baseMs * 2^attempt, capped at maxMs. */
export function backoffDelay(attempt: number, baseMs = 100, maxMs = 30_000): number {
  return Math.min(baseMs * Math.pow(2, attempt), maxMs);
}

/** Milliseconds since Unix epoch → ISO string. */
export function msToIso(ms: number): string {
  return new Date(ms).toISOString();
}

// ── Data Structures ───────────────────────────────────────────────────────────

/**
 * Fixed-size circular buffer. Oldest entries auto-evicted when capacity exceeded.
 */
export class CircularBuffer<T> {
  private buf: T[] = [];
  constructor(private readonly capacity: number) {}

  push(item: T): void {
    if (this.buf.length >= this.capacity) this.buf.shift();
    this.buf.push(item);
  }

  toArray(): T[] { return [...this.buf]; }
  get length(): number { return this.buf.length; }
  clear(): void { this.buf = []; }
  last(): T | undefined { return this.buf[this.buf.length - 1]; }
  first(): T | undefined { return this.buf[0]; }
}

/**
 * TTL Map: auto-expires entries after a configurable duration.
 */
export class TtlMap<K, V> {
  private readonly store = new Map<K, { value: V; expiresAt: number }>();

  constructor(private readonly defaultTtlMs: number) {}

  set(key: K, value: V, ttlMs?: number): void {
    this.store.set(key, { value, expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs) });
  }

  get(key: K): V | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) { this.store.delete(key); return undefined; }
    return entry.value;
  }

  has(key: K): boolean { return this.get(key) !== undefined; }

  delete(key: K): boolean { return this.store.delete(key); }

  evict(): number {
    const now = Date.now();
    let count = 0;
    for (const [k, v] of this.store) {
      if (now > v.expiresAt) { this.store.delete(k); count++; }
    }
    return count;
  }

  get size(): number { return this.store.size; }
}
