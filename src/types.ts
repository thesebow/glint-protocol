export const GLINT_VERSION = 1 as const;
export const GLINT_DOMAIN_PREFIX = 'glint-v1\n';
export const GLINT_STREAM_END_TYPE = 'glint.stream.end';
export const GLINT_MEDIA_TYPE = 'application/glint+json';
export const GLINT_NDJSON_MEDIA_TYPE = 'application/x-ndjson';
export const GLINT_HTTP_META_KEY = 'glint.http';

export type GlintAlgorithm = 'HS256' | 'Ed25519';

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonArray = JsonValue[];

export type GlintMeta = Readonly<Record<string, string>>;

export interface GlintUnsignedEnvelope<T extends JsonValue = JsonValue> {
  readonly v: typeof GLINT_VERSION;
  readonly id: string;
  readonly type: string;
  readonly iss: string;
  readonly sub?: string;
  readonly ts: number;
  readonly exp?: number;
  readonly alg: GlintAlgorithm;
  readonly kid: string;
  readonly sid?: string;
  readonly seq?: number;
  readonly prev?: string;
  readonly meta?: GlintMeta;
  readonly data: T;
}

export interface GlintEnvelope<T extends JsonValue = JsonValue> extends GlintUnsignedEnvelope<T> {
  readonly sig: string;
}

export interface ParseLimits {
  readonly maxBytes?: number;
  readonly maxDepth?: number;
  readonly maxNodes?: number;
}

export const DEFAULT_PARSE_LIMITS: Required<ParseLimits> = {
  maxBytes: 1_048_576,
  maxDepth: 32,
  maxNodes: 10_000,
};

export interface GlintSigningKey {
  readonly kid: string;
  readonly alg: GlintAlgorithm;
  readonly key: CryptoKey;
  readonly expiresAt?: number;
}

export interface GlintVerificationKey {
  readonly kid: string;
  readonly alg: GlintAlgorithm;
  readonly key: CryptoKey;
  readonly expiresAt?: number;
}

export type KeyResolver = (
  kid: string,
  alg: GlintAlgorithm,
) => GlintVerificationKey | undefined | Promise<GlintVerificationKey | undefined>;

export interface ReplayStore {
  /**
   * Atomically checks whether `key` was already seen and records it with TTL `ttlMs`.
   * Returns `true` if newly recorded (not a replay), or `false` if already present (replay).
   */
  checkAndRecord(key: string, ttlMs: number, nowMs: number): boolean | Promise<boolean>;
}

export interface CreateEnvelopeOptions<T extends JsonValue = JsonValue> {
  readonly id?: string;
  readonly type: string;
  readonly iss: string;
  readonly sub?: string;
  readonly ts?: number;
  readonly exp?: number;
  readonly sid?: string;
  readonly seq?: number;
  readonly prev?: string;
  readonly meta?: GlintMeta;
  readonly data: T;
  readonly key: GlintSigningKey;
  readonly limits?: ParseLimits;
}

export interface VerifyEnvelopeOptions {
  readonly resolveKey: KeyResolver;
  readonly algorithms: readonly GlintAlgorithm[];
  readonly expectedIss?: string | readonly string[];
  readonly expectedType?: string | readonly string[];
  readonly nowMs?: number;
  readonly maxAgeMs?: number | null;
  readonly clockSkewMs?: number;
  readonly replayStore?: ReplayStore;
  readonly limits?: ParseLimits;
}

export interface VerifiedEnvelope<T extends JsonValue = JsonValue> {
  readonly envelope: GlintEnvelope<T>;
  readonly digest: string;
  readonly canonicalUnsigned: string;
  readonly verifiedAt: number;
}

export interface GlintCursor {
  readonly v: typeof GLINT_VERSION;
  readonly sid: string;
  readonly lastSeq: number;
  readonly lastDigest: string;
  readonly closed: boolean;
}

export interface GlintStreamEndData extends JsonObject {
  count: number;
  reason?: string;
}
