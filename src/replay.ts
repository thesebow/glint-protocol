import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import type { ReplayStore } from './types.js';

export interface MemoryReplayStoreOptions {
  readonly maxEntries?: number;
}

const DEFAULT_MAX_ENTRIES = 50_000;

export class MemoryReplayStore implements ReplayStore {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;

  public constructor(options?: MemoryReplayStoreOptions) {
    const maxEntries = options?.maxEntries ?? DEFAULT_MAX_ENTRIES;
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        'maxEntries must be a positive integer',
      );
    }
    this.maxEntries = maxEntries;
  }

  public checkAndRecord(key: string, ttlMs: number, nowMs: number): boolean {
    this.pruneExpired(nowMs);
    const existingExpiry = this.entries.get(key);
    if (existingExpiry !== undefined && existingExpiry > nowMs) {
      return false;
    }

    if (this.entries.size >= this.maxEntries) {
      // Evict oldest entry (insertion order) to keep memory strictly bounded under flood attacks.
      const oldest = this.entries.keys().next();
      if (!oldest.done) {
        this.entries.delete(oldest.value);
      }
    }

    const boundedTtl = Math.max(1_000, ttlMs);
    this.entries.set(key, nowMs + boundedTtl);
    return true;
  }

  public pruneExpired(nowMs: number): number {
    let removed = 0;
    for (const [key, expiresAt] of this.entries) {
      if (expiresAt <= nowMs) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  public get size(): number {
    return this.entries.size;
  }

  public clear(): void {
    this.entries.clear();
  }
}
