import { canonicalize, parseStrictJson } from './canonical.js';
import { expectedSignatureLength, sha256Base64Url, signBytes, verifyBytes } from './crypto.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  concatBytes,
  generateGlintId,
  utf8Encode,
} from './encoding.js';
import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import {
  GLINT_DOMAIN_PREFIX,
  GLINT_VERSION,
  type CreateEnvelopeOptions,
  type GlintAlgorithm,
  type GlintEnvelope,
  type GlintMeta,
  type GlintUnsignedEnvelope,
  type JsonObject,
  type JsonValue,
  type ParseLimits,
  type VerifiedEnvelope,
  type VerifyEnvelopeOptions,
} from './types.js';

const DOMAIN_BYTES = utf8Encode(GLINT_DOMAIN_PREFIX);

const ALLOWED_TOP_LEVEL_KEYS = new Set<string>([
  'v',
  'id',
  'type',
  'iss',
  'sub',
  'ts',
  'exp',
  'alg',
  'kid',
  'sid',
  'seq',
  'prev',
  'meta',
  'data',
  'sig',
]);

const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const TYPE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const META_KEY_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;
const MAX_META_ENTRIES = 32;
const MAX_META_VALUE_LEN = 512;
const DEFAULT_MAX_AGE_MS = 300_000;
const DEFAULT_CLOCK_SKEW_MS = 30_000;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function assertNonEmptyText(value: unknown, field: string, maxLen: number): string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > maxLen ||
    hasControlChars(value)
  ) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      `Envelope field "${field}" must be a non-empty printable string (1..${maxLen} chars)`,
    );
  }
  return value;
}

function assertPattern(value: unknown, field: string, pattern: RegExp): string {
  if (typeof value !== 'string' || !pattern.test(value)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      `Envelope field "${field}" has invalid format`,
    );
  }
  return value;
}

function assertAlgorithm(value: unknown): GlintAlgorithm {
  if (value === 'HS256' || value === 'Ed25519') {
    return value;
  }
  throw new GlintError(
    GLINT_ERROR_CODES.UNSUPPORTED_ALGORITHM,
    'Envelope field "alg" must be "HS256" or "Ed25519"',
  );
}

function assertSafeNonNegInt(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      `Envelope field "${field}" must be a non-negative safe integer`,
    );
  }
  return value;
}

function validateMeta(value: unknown): GlintMeta {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Envelope field "meta" must be a plain string-to-string object',
    );
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > MAX_META_ENTRIES) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      `Envelope field "meta" exceeds maximum of ${MAX_META_ENTRIES} entries`,
    );
  }
  const clean: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (!META_KEY_PATTERN.test(k)) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        `Envelope meta key "${k}" has invalid format`,
      );
    }
    if (typeof v !== 'string' || v.length > MAX_META_VALUE_LEN || hasControlChars(v)) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        `Envelope meta value for "${k}" must be a printable string (<= ${MAX_META_VALUE_LEN} chars)`,
      );
    }
    clean[k] = v;
  }
  return clean;
}

function validateUnsignedShape<T extends JsonValue>(raw: JsonObject): GlintUnsignedEnvelope<T> {
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        `Unknown top-level envelope field "${key}" is rejected`,
      );
    }
  }

  if (raw['v'] !== GLINT_VERSION) {
    throw new GlintError(
      GLINT_ERROR_CODES.UNSUPPORTED_VERSION,
      `Unsupported Glint protocol version (expected ${GLINT_VERSION})`,
    );
  }

  const id = assertPattern(raw['id'], 'id', ID_PATTERN);
  const type = assertPattern(raw['type'], 'type', TYPE_PATTERN);
  const iss = assertNonEmptyText(raw['iss'], 'iss', 256);
  const ts = assertSafeNonNegInt(raw['ts'], 'ts');
  const alg = assertAlgorithm(raw['alg']);
  const kid = assertPattern(raw['kid'], 'kid', ID_PATTERN);

  if (!Object.prototype.hasOwnProperty.call(raw, 'data')) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Envelope field "data" is required');
  }

  const sub = raw['sub'] !== undefined ? assertNonEmptyText(raw['sub'], 'sub', 256) : undefined;
  const exp = raw['exp'] !== undefined ? assertSafeNonNegInt(raw['exp'], 'exp') : undefined;
  if (exp !== undefined && exp < ts) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Envelope "exp" must be greater than or equal to "ts"',
    );
  }

  const sid = raw['sid'] !== undefined ? assertPattern(raw['sid'], 'sid', ID_PATTERN) : undefined;
  const seq = raw['seq'] !== undefined ? assertSafeNonNegInt(raw['seq'], 'seq') : undefined;
  const prev =
    raw['prev'] !== undefined ? assertPattern(raw['prev'], 'prev', DIGEST_PATTERN) : undefined;

  if ((sid === undefined) !== (seq === undefined)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Envelope fields "sid" and "seq" must either both be present or both be omitted',
    );
  }
  if (sid === undefined && prev !== undefined) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Envelope field "prev" requires "sid" and "seq"',
    );
  }
  if (seq === 0 && prev !== undefined) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Genesis stream frame (seq=0) must not include "prev"',
    );
  }
  if (seq !== undefined && seq > 0 && prev === undefined) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Non-genesis stream frame (seq>0) must include "prev"',
    );
  }

  const meta = raw['meta'] !== undefined ? validateMeta(raw['meta']) : undefined;
  const data = raw['data'] as T;

  const unsigned: {
    v: typeof GLINT_VERSION;
    id: string;
    type: string;
    iss: string;
    sub?: string;
    ts: number;
    exp?: number;
    alg: GlintAlgorithm;
    kid: string;
    sid?: string;
    seq?: number;
    prev?: string;
    meta?: GlintMeta;
    data: T;
  } = {
    v: GLINT_VERSION,
    id,
    type,
    iss,
    ts,
    alg,
    kid,
    data,
  };

  if (sub !== undefined) unsigned.sub = sub;
  if (exp !== undefined) unsigned.exp = exp;
  if (sid !== undefined) unsigned.sid = sid;
  if (seq !== undefined) unsigned.seq = seq;
  if (prev !== undefined) unsigned.prev = prev;
  if (meta !== undefined) unsigned.meta = meta;

  return unsigned;
}

export function buildSigningInput(
  unsigned: GlintUnsignedEnvelope,
  limits?: ParseLimits,
): { readonly canonicalUnsigned: string; readonly signingBytes: Uint8Array } {
  const canonicalUnsigned = canonicalize(unsigned, limits);
  const signingBytes = concatBytes(DOMAIN_BYTES, utf8Encode(canonicalUnsigned));
  return { canonicalUnsigned, signingBytes };
}

export async function computeEnvelopeDigest(
  envelope: GlintUnsignedEnvelope | GlintEnvelope,
  limits?: ParseLimits,
): Promise<string> {
  const withoutSig = stripSignature(envelope);
  const { signingBytes } = buildSigningInput(withoutSig, limits);
  return sha256Base64Url(signingBytes);
}

function stripSignature<T extends JsonValue>(
  envelope: GlintUnsignedEnvelope<T> | GlintEnvelope<T>,
): GlintUnsignedEnvelope<T> {
  const copy: Record<string, unknown> = { ...envelope };
  delete copy['sig'];
  return validateUnsignedShape<T>(copy as JsonObject);
}

export function parseEnvelope<T extends JsonValue = JsonValue>(
  input: string | Uint8Array | GlintEnvelope<T>,
  limits?: ParseLimits,
): GlintEnvelope<T> {
  let rawValue: JsonValue;
  if (typeof input === 'string' || input instanceof Uint8Array) {
    rawValue = parseStrictJson(input, limits);
  } else {
    // Re-canonicalize + re-parse plain object inputs to enforce identical depth/node/key invariants.
    rawValue = parseStrictJson(canonicalize(input, limits), limits);
  }

  if (rawValue === null || typeof rawValue !== 'object' || Array.isArray(rawValue)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Glint envelope must be a JSON object',
    );
  }

  const unsigned = validateUnsignedShape<T>(rawValue);
  const sig = rawValue['sig'];
  if (typeof sig !== 'string' || sig.length === 0) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Envelope field "sig" is required');
  }
  const sigBytes = base64UrlDecode(sig);
  if (sigBytes.byteLength !== expectedSignatureLength(unsigned.alg)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      `Envelope "sig" byte length does not match algorithm ${unsigned.alg}`,
    );
  }

  return { ...unsigned, sig };
}

export async function createEnvelope<T extends JsonValue = JsonValue>(
  options: CreateEnvelopeOptions<T>,
): Promise<GlintEnvelope<T>> {
  const ts = options.ts ?? Date.now();
  if (options.key.expiresAt !== undefined && ts > options.key.expiresAt) {
    throw new GlintError(
      GLINT_ERROR_CODES.KEY_EXPIRED,
      `Signing key "${options.key.kid}" has expired`,
    );
  }

  const raw: Record<string, unknown> = {
    v: GLINT_VERSION,
    id: options.id ?? generateGlintId(),
    type: options.type,
    iss: options.iss,
    ts,
    alg: options.key.alg,
    kid: options.key.kid,
    data: options.data,
  };
  if (options.sub !== undefined) raw['sub'] = options.sub;
  if (options.exp !== undefined) raw['exp'] = options.exp;
  if (options.sid !== undefined) raw['sid'] = options.sid;
  if (options.seq !== undefined) raw['seq'] = options.seq;
  if (options.prev !== undefined) raw['prev'] = options.prev;
  if (options.meta !== undefined) raw['meta'] = options.meta;

  const unsigned = validateUnsignedShape<T>(raw as JsonObject);
  const { signingBytes } = buildSigningInput(unsigned, options.limits);
  const signatureBytes = await signBytes(options.key, signingBytes);
  const sig = base64UrlEncode(signatureBytes);

  return { ...unsigned, sig };
}

export function serializeEnvelope(envelope: GlintEnvelope, limits?: ParseLimits): string {
  return canonicalize(envelope, limits);
}

function matchesAllowlist(actual: string, expected: string | readonly string[]): boolean {
  if (typeof expected === 'string') {
    return actual === expected;
  }
  return expected.includes(actual);
}

export async function verifyEnvelope<T extends JsonValue = JsonValue>(
  input: string | Uint8Array | GlintEnvelope<T>,
  options: VerifyEnvelopeOptions,
): Promise<VerifiedEnvelope<T>> {
  if (options.algorithms.length === 0) {
    throw new GlintError(
      GLINT_ERROR_CODES.UNSUPPORTED_ALGORITHM,
      'VerifyEnvelopeOptions.algorithms must contain at least one allowed algorithm',
    );
  }

  const envelope = parseEnvelope<T>(input, options.limits);

  if (!options.algorithms.includes(envelope.alg)) {
    throw new GlintError(
      GLINT_ERROR_CODES.ALG_MISMATCH,
      `Envelope algorithm "${envelope.alg}" is not in the allowed algorithms list`,
    );
  }

  if (options.expectedIss !== undefined && !matchesAllowlist(envelope.iss, options.expectedIss)) {
    throw new GlintError(
      GLINT_ERROR_CODES.ISSUER_MISMATCH,
      'Envelope issuer does not match expected issuer policy',
    );
  }

  if (
    options.expectedType !== undefined &&
    !matchesAllowlist(envelope.type, options.expectedType)
  ) {
    throw new GlintError(
      GLINT_ERROR_CODES.TYPE_MISMATCH,
      'Envelope type does not match expected type policy',
    );
  }

  const nowMs = options.nowMs ?? Date.now();
  const clockSkewMs = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;
  const maxAgeMs = options.maxAgeMs === undefined ? DEFAULT_MAX_AGE_MS : options.maxAgeMs;

  if (!Number.isSafeInteger(clockSkewMs) || clockSkewMs < 0) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'clockSkewMs must be a non-negative safe integer',
    );
  }

  if (envelope.ts > nowMs + clockSkewMs) {
    throw new GlintError(
      GLINT_ERROR_CODES.CLOCK_SKEW,
      'Envelope timestamp is too far in the future',
    );
  }

  if (envelope.exp !== undefined && nowMs > envelope.exp + clockSkewMs) {
    throw new GlintError(GLINT_ERROR_CODES.EXPIRED, 'Envelope has expired');
  }

  if (maxAgeMs !== null) {
    if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        'maxAgeMs must be a non-negative safe integer or null',
      );
    }
    if (nowMs - envelope.ts > maxAgeMs + clockSkewMs) {
      throw new GlintError(GLINT_ERROR_CODES.EXPIRED, 'Envelope exceeds maximum allowed age');
    }
  }

  const resolvedKey = await options.resolveKey(envelope.kid, envelope.alg);
  if (resolvedKey === undefined) {
    throw new GlintError(
      GLINT_ERROR_CODES.KEY_NOT_FOUND,
      `Verification key "${envelope.kid}" was not found`,
    );
  }
  if (resolvedKey.alg !== envelope.alg) {
    throw new GlintError(
      GLINT_ERROR_CODES.ALG_MISMATCH,
      `Resolved key "${resolvedKey.kid}" algorithm (${resolvedKey.alg}) does not match envelope (${envelope.alg})`,
    );
  }
  if (resolvedKey.expiresAt !== undefined && nowMs > resolvedKey.expiresAt + clockSkewMs) {
    throw new GlintError(
      GLINT_ERROR_CODES.KEY_EXPIRED,
      `Verification key "${resolvedKey.kid}" has expired`,
    );
  }

  const unsigned = stripSignature(envelope);
  const { canonicalUnsigned, signingBytes } = buildSigningInput(unsigned, options.limits);
  const signatureBytes = base64UrlDecode(envelope.sig);

  const valid = await verifyBytes(resolvedKey, signingBytes, signatureBytes);
  if (!valid) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_SIGNATURE,
      'Envelope signature verification failed',
    );
  }

  // Record replay entry only AFTER cryptographic verification succeeds so unauthenticated
  // callers cannot pollute the replay cache with forged IDs.
  if (options.replayStore !== undefined) {
    const replayKey = `${envelope.iss}\u0000${envelope.id}`;
    const ttlMs =
      envelope.exp !== undefined
        ? Math.max(1_000, envelope.exp - nowMs + clockSkewMs)
        : (maxAgeMs ?? DEFAULT_MAX_AGE_MS) + clockSkewMs * 2;
    const recorded = await options.replayStore.checkAndRecord(replayKey, ttlMs, nowMs);
    if (!recorded) {
      throw new GlintError(
        GLINT_ERROR_CODES.REPLAY_DETECTED,
        'Duplicate envelope detected by replay store',
      );
    }
  }

  const digest = await sha256Base64Url(signingBytes);
  return {
    envelope,
    digest,
    canonicalUnsigned,
    verifiedAt: nowMs,
  };
}

export interface InspectedEnvelope {
  readonly verified: false;
  readonly v: number;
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
  readonly digest: string;
}

/**
 * Parses envelope structure and computes its canonical digest WITHOUT verifying the signature.
 * Always returns `verified: false`; never use inspected output for authorization decisions.
 */
export async function inspectEnvelope(
  input: string | Uint8Array | GlintEnvelope,
  limits?: ParseLimits,
): Promise<InspectedEnvelope> {
  const envelope = parseEnvelope(input, limits);
  const digest = await computeEnvelopeDigest(envelope, limits);
  const out: {
    verified: false;
    v: number;
    id: string;
    type: string;
    iss: string;
    sub?: string;
    ts: number;
    exp?: number;
    alg: GlintAlgorithm;
    kid: string;
    sid?: string;
    seq?: number;
    prev?: string;
    meta?: GlintMeta;
    digest: string;
  } = {
    verified: false,
    v: envelope.v,
    id: envelope.id,
    type: envelope.type,
    iss: envelope.iss,
    ts: envelope.ts,
    alg: envelope.alg,
    kid: envelope.kid,
    digest,
  };
  if (envelope.sub !== undefined) out.sub = envelope.sub;
  if (envelope.exp !== undefined) out.exp = envelope.exp;
  if (envelope.sid !== undefined) out.sid = envelope.sid;
  if (envelope.seq !== undefined) out.seq = envelope.seq;
  if (envelope.prev !== undefined) out.prev = envelope.prev;
  if (envelope.meta !== undefined) out.meta = envelope.meta;
  return out;
}
