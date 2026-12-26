import { canonicalize, parseStrictJson } from './canonical.js';
import { importEd25519PublicKey, importHs256Key } from './crypto.js';
import { verifyEnvelope } from './envelope.js';
import { isGlintError, type GlintErrorCode } from './errors.js';
import { verifyHttpRequest } from './http.js';
import { KeyRing } from './keyring.js';
import { MemoryReplayStore } from './replay.js';
import { GlintStreamVerifier } from './stream.js';
import type { GlintAlgorithm, ParseLimits } from './types.js';

export interface ConformanceKeySpec {
  readonly kid: string;
  readonly alg: GlintAlgorithm;
  readonly secret?: string;
  readonly publicKeySpki?: string;
  readonly expiresAt?: number;
}

export interface CanonicalizationVector {
  readonly name: string;
  readonly input: string;
  readonly expectedCanonical?: string;
  readonly expectedError?: GlintErrorCode;
  readonly limits?: ParseLimits;
}

export interface EnvelopeVector {
  readonly name: string;
  readonly envelope: string;
  readonly algorithms: readonly GlintAlgorithm[];
  readonly nowMs: number;
  readonly maxAgeMs?: number | null;
  readonly clockSkewMs?: number;
  readonly expectedIss?: string;
  readonly expectedType?: string;
  readonly expectedDigest?: string;
  readonly expectedError?: GlintErrorCode;
  readonly replayTwice?: boolean;
}

export interface StreamVector {
  readonly name: string;
  readonly frames: readonly string[];
  readonly algorithms: readonly GlintAlgorithm[];
  readonly nowMs: number;
  readonly maxAgeMs?: number | null;
  readonly cursor?: string;
  readonly requireClosed?: boolean;
  readonly expectedFinalDigest?: string;
  readonly expectedError?: GlintErrorCode;
}

export interface HttpVector {
  readonly name: string;
  readonly method: string;
  readonly url: string;
  readonly body: string;
  readonly algorithms: readonly GlintAlgorithm[];
  readonly nowMs: number;
  readonly maxAgeMs?: number | null;
  readonly expectedDigest?: string;
  readonly expectedError?: GlintErrorCode;
}

export interface ConformanceSuite {
  readonly version: number;
  readonly keys: readonly ConformanceKeySpec[];
  readonly canonicalization: readonly CanonicalizationVector[];
  readonly envelopes: readonly EnvelopeVector[];
  readonly streams: readonly StreamVector[];
  readonly http: readonly HttpVector[];
}

export interface VectorResult {
  readonly category: 'canonicalization' | 'envelope' | 'stream' | 'http';
  readonly name: string;
  readonly passed: boolean;
  readonly message?: string;
}

export interface ConformanceReport {
  readonly passed: boolean;
  readonly total: number;
  readonly passedCount: number;
  readonly failedCount: number;
  readonly results: readonly VectorResult[];
}

async function buildKeyRing(specs: readonly ConformanceKeySpec[]): Promise<KeyRing> {
  const ring = new KeyRing();
  for (const spec of specs) {
    const opts = spec.expiresAt !== undefined ? { expiresAt: spec.expiresAt } : undefined;
    if (spec.alg === 'HS256') {
      if (spec.secret === undefined) {
        throw new Error(`Missing secret for HS256 key "${spec.kid}"`);
      }
      const { verificationKey } = await importHs256Key(spec.secret, spec.kid, opts);
      ring.add(verificationKey);
    } else {
      if (spec.publicKeySpki === undefined) {
        throw new Error(`Missing publicKeySpki for Ed25519 key "${spec.kid}"`);
      }
      const verificationKey = await importEd25519PublicKey(spec.publicKeySpki, spec.kid, opts);
      ring.add(verificationKey);
    }
  }
  return ring;
}

export async function runConformanceSuite(suite: ConformanceSuite): Promise<ConformanceReport> {
  const ring = await buildKeyRing(suite.keys);
  const resolveKey = ring.asResolver();
  const results: VectorResult[] = [];

  for (const vec of suite.canonicalization) {
    try {
      const parsed = parseStrictJson(vec.input, vec.limits);
      const canonical = canonicalize(parsed, vec.limits);
      if (vec.expectedError !== undefined) {
        results.push({
          category: 'canonicalization',
          name: vec.name,
          passed: false,
          message: `Expected error ${vec.expectedError}, but succeeded`,
        });
      } else if (canonical !== vec.expectedCanonical) {
        results.push({
          category: 'canonicalization',
          name: vec.name,
          passed: false,
          message: `Canonical mismatch: expected ${vec.expectedCanonical ?? '<none>'}, got ${canonical}`,
        });
      } else {
        results.push({ category: 'canonicalization', name: vec.name, passed: true });
      }
    } catch (err) {
      const actualCode = isGlintError(err) ? err.code : 'UNKNOWN';
      if (vec.expectedError !== undefined && actualCode === vec.expectedError) {
        results.push({ category: 'canonicalization', name: vec.name, passed: true });
      } else {
        results.push({
          category: 'canonicalization',
          name: vec.name,
          passed: false,
          message: `Unexpected error ${actualCode} (expected ${vec.expectedError ?? 'success'})`,
        });
      }
    }
  }

  for (const vec of suite.envelopes) {
    const replayStore = vec.replayTwice === true ? new MemoryReplayStore() : undefined;
    try {
      const baseOpts: {
        resolveKey: typeof resolveKey;
        algorithms: readonly GlintAlgorithm[];
        nowMs: number;
        maxAgeMs?: number | null;
        clockSkewMs?: number;
        expectedIss?: string;
        expectedType?: string;
        replayStore?: MemoryReplayStore;
      } = {
        resolveKey,
        algorithms: vec.algorithms,
        nowMs: vec.nowMs,
      };
      if (vec.maxAgeMs !== undefined) baseOpts.maxAgeMs = vec.maxAgeMs;
      if (vec.clockSkewMs !== undefined) baseOpts.clockSkewMs = vec.clockSkewMs;
      if (vec.expectedIss !== undefined) baseOpts.expectedIss = vec.expectedIss;
      if (vec.expectedType !== undefined) baseOpts.expectedType = vec.expectedType;
      if (replayStore !== undefined) baseOpts.replayStore = replayStore;

      const verified = await verifyEnvelope(vec.envelope, baseOpts);
      if (vec.replayTwice === true) {
        await verifyEnvelope(vec.envelope, baseOpts);
      }

      if (vec.expectedError !== undefined) {
        results.push({
          category: 'envelope',
          name: vec.name,
          passed: false,
          message: `Expected error ${vec.expectedError}, but verification succeeded`,
        });
      } else if (vec.expectedDigest !== undefined && verified.digest !== vec.expectedDigest) {
        results.push({
          category: 'envelope',
          name: vec.name,
          passed: false,
          message: `Digest mismatch: expected ${vec.expectedDigest}, got ${verified.digest}`,
        });
      } else {
        results.push({ category: 'envelope', name: vec.name, passed: true });
      }
    } catch (err) {
      const actualCode = isGlintError(err) ? err.code : 'UNKNOWN';
      if (vec.expectedError !== undefined && actualCode === vec.expectedError) {
        results.push({ category: 'envelope', name: vec.name, passed: true });
      } else {
        results.push({
          category: 'envelope',
          name: vec.name,
          passed: false,
          message: `Unexpected error ${actualCode} (expected ${vec.expectedError ?? 'success'})`,
        });
      }
    }
  }

  for (const vec of suite.streams) {
    try {
      const verifierOpts: {
        resolveKey: typeof resolveKey;
        algorithms: readonly GlintAlgorithm[];
        nowMs: number;
        maxAgeMs?: number | null;
        cursor?: string;
      } = {
        resolveKey,
        algorithms: vec.algorithms,
        nowMs: vec.nowMs,
      };
      if (vec.maxAgeMs !== undefined) verifierOpts.maxAgeMs = vec.maxAgeMs;
      if (vec.cursor !== undefined) verifierOpts.cursor = vec.cursor;

      const verifier = new GlintStreamVerifier(verifierOpts);
      let finalDigest = '';
      for (const frame of vec.frames) {
        const verified = await verifier.verifyFrame(frame);
        finalDigest = verified.digest;
      }
      if (vec.requireClosed === true) {
        verifier.assertClosed();
      }

      if (vec.expectedError !== undefined) {
        results.push({
          category: 'stream',
          name: vec.name,
          passed: false,
          message: `Expected error ${vec.expectedError}, but stream succeeded`,
        });
      } else if (vec.expectedFinalDigest !== undefined && finalDigest !== vec.expectedFinalDigest) {
        results.push({
          category: 'stream',
          name: vec.name,
          passed: false,
          message: `Final digest mismatch: expected ${vec.expectedFinalDigest}, got ${finalDigest}`,
        });
      } else {
        results.push({ category: 'stream', name: vec.name, passed: true });
      }
    } catch (err) {
      const actualCode = isGlintError(err) ? err.code : 'UNKNOWN';
      if (vec.expectedError !== undefined && actualCode === vec.expectedError) {
        results.push({ category: 'stream', name: vec.name, passed: true });
      } else {
        results.push({
          category: 'stream',
          name: vec.name,
          passed: false,
          message: `Unexpected error ${actualCode} (expected ${vec.expectedError ?? 'success'})`,
        });
      }
    }
  }

  for (const vec of suite.http) {
    try {
      const httpOpts: {
        method: string;
        url: string;
        body: string;
        resolveKey: typeof resolveKey;
        algorithms: readonly GlintAlgorithm[];
        nowMs: number;
        maxAgeMs?: number | null;
      } = {
        method: vec.method,
        url: vec.url,
        body: vec.body,
        resolveKey,
        algorithms: vec.algorithms,
        nowMs: vec.nowMs,
      };
      if (vec.maxAgeMs !== undefined) httpOpts.maxAgeMs = vec.maxAgeMs;

      const verified = await verifyHttpRequest(httpOpts);
      if (vec.expectedError !== undefined) {
        results.push({
          category: 'http',
          name: vec.name,
          passed: false,
          message: `Expected error ${vec.expectedError}, but HTTP verification succeeded`,
        });
      } else if (vec.expectedDigest !== undefined && verified.digest !== vec.expectedDigest) {
        results.push({
          category: 'http',
          name: vec.name,
          passed: false,
          message: `HTTP digest mismatch: expected ${vec.expectedDigest}, got ${verified.digest}`,
        });
      } else {
        results.push({ category: 'http', name: vec.name, passed: true });
      }
    } catch (err) {
      const actualCode = isGlintError(err) ? err.code : 'UNKNOWN';
      if (vec.expectedError !== undefined && actualCode === vec.expectedError) {
        results.push({ category: 'http', name: vec.name, passed: true });
      } else {
        results.push({
          category: 'http',
          name: vec.name,
          passed: false,
          message: `Unexpected error ${actualCode} (expected ${vec.expectedError ?? 'success'})`,
        });
      }
    }
  }

  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.length - passedCount;
  return {
    passed: failedCount === 0,
    total: results.length,
    passedCount,
    failedCount,
    results,
  };
}
