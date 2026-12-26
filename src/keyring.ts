import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import type { GlintAlgorithm, GlintVerificationKey, KeyResolver } from './types.js';

export class KeyRing {
  private readonly keys = new Map<string, GlintVerificationKey>();

  public constructor(initialKeys: readonly GlintVerificationKey[] = []) {
    for (const key of initialKeys) {
      this.add(key);
    }
  }

  public add(key: GlintVerificationKey): this {
    if (this.keys.has(key.kid)) {
      throw new GlintError(
        GLINT_ERROR_CODES.INVALID_KEY,
        `Key with kid "${key.kid}" already exists in KeyRing`,
      );
    }
    this.keys.set(key.kid, key);
    return this;
  }

  public rotate(key: GlintVerificationKey): this {
    this.keys.set(key.kid, key);
    return this;
  }

  public revoke(kid: string): boolean {
    return this.keys.delete(kid);
  }

  public get(kid: string): GlintVerificationKey | undefined {
    return this.keys.get(kid);
  }

  public listKeyIds(): readonly string[] {
    return Array.from(this.keys.keys());
  }

  public asResolver(): KeyResolver {
    return (kid: string, alg: GlintAlgorithm): GlintVerificationKey | undefined => {
      const key = this.keys.get(kid);
      if (key === undefined) {
        return undefined;
      }
      if (key.alg !== alg) {
        throw new GlintError(
          GLINT_ERROR_CODES.ALG_MISMATCH,
          `Key "${kid}" is pinned to ${key.alg}, cannot verify ${alg}`,
        );
      }
      return key;
    };
  }
}
