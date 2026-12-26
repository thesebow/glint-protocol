import { constantTimeStringEqual } from './encoding.js';
import { createEnvelope, serializeEnvelope, verifyEnvelope } from './envelope.js';
import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import {
  GLINT_HTTP_META_KEY,
  GLINT_MEDIA_TYPE,
  GLINT_VERSION,
  type CreateEnvelopeOptions,
  type GlintEnvelope,
  type JsonValue,
  type VerifiedEnvelope,
  type VerifyEnvelopeOptions,
} from './types.js';

const METHOD_PATTERN = /^[A-Z]{1,16}$/;

export function normalizeHttpBinding(method: string, urlOrPath: string): string {
  const normalizedMethod = method.trim().toUpperCase();
  if (!METHOD_PATTERN.test(normalizedMethod)) {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'HTTP method must be 1..16 ASCII uppercase letters',
    );
  }
  const trimmedTarget = urlOrPath.trim();
  if (trimmedTarget.length === 0 || trimmedTarget.startsWith('//')) {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'HTTP URL or path must be a valid absolute URL or origin-relative path',
    );
  }

  let parsed: URL;
  try {
    parsed = trimmedTarget.startsWith('/')
      ? new URL(trimmedTarget, 'https://glint.invalid')
      : new URL(trimmedTarget);
  } catch {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'HTTP URL or path could not be parsed',
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'HTTP binding only permits http: or https: URLs',
    );
  }

  const target = `${parsed.pathname}${parsed.search}`;
  for (let i = 0; i < target.length; i += 1) {
    const code = target.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new GlintError(
        GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
        'HTTP path contains control characters',
      );
    }
  }
  return `${normalizedMethod} ${target}`;
}

export interface SignHttpRequestOptions<
  T extends JsonValue = JsonValue,
> extends CreateEnvelopeOptions<T> {
  readonly method: string;
  readonly url: string;
}

export interface SignedHttpRequest<T extends JsonValue = JsonValue> {
  readonly envelope: GlintEnvelope<T>;
  readonly body: string;
  readonly binding: string;
  readonly headers: Readonly<Record<string, string>>;
}

export async function signHttpRequest<T extends JsonValue = JsonValue>(
  options: SignHttpRequestOptions<T>,
): Promise<SignedHttpRequest<T>> {
  const binding = normalizeHttpBinding(options.method, options.url);
  const existingBinding = options.meta?.[GLINT_HTTP_META_KEY];
  if (existingBinding !== undefined && existingBinding !== binding) {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'Conflicting glint.http metadata provided to signHttpRequest',
    );
  }

  const envelopeOpts: CreateEnvelopeOptions<T> = {
    type: options.type,
    iss: options.iss,
    data: options.data,
    key: options.key,
    meta: {
      ...options.meta,
      [GLINT_HTTP_META_KEY]: binding,
    },
    ...(options.id !== undefined ? { id: options.id } : {}),
    ...(options.sub !== undefined ? { sub: options.sub } : {}),
    ...(options.ts !== undefined ? { ts: options.ts } : {}),
    ...(options.exp !== undefined ? { exp: options.exp } : {}),
    ...(options.sid !== undefined ? { sid: options.sid } : {}),
    ...(options.seq !== undefined ? { seq: options.seq } : {}),
    ...(options.prev !== undefined ? { prev: options.prev } : {}),
    ...(options.limits !== undefined ? { limits: options.limits } : {}),
  };

  const envelope = await createEnvelope<T>(envelopeOpts);

  const body = serializeEnvelope(envelope, options.limits);
  return {
    envelope,
    body,
    binding,
    headers: {
      'content-type': GLINT_MEDIA_TYPE,
      'x-glint-version': String(GLINT_VERSION),
      'x-glint-id': envelope.id,
      'x-glint-kid': envelope.kid,
      'x-glint-alg': envelope.alg,
    },
  };
}

export interface VerifyHttpRequestOptions extends VerifyEnvelopeOptions {
  readonly method: string;
  readonly url: string;
  readonly body: string | Uint8Array | GlintEnvelope;
}

export async function verifyHttpRequest<T extends JsonValue = JsonValue>(
  options: VerifyHttpRequestOptions,
): Promise<VerifiedEnvelope<T>> {
  const expectedBinding = normalizeHttpBinding(options.method, options.url);
  const verifyOpts: VerifyEnvelopeOptions = {
    resolveKey: options.resolveKey,
    algorithms: options.algorithms,
    ...(options.expectedIss !== undefined ? { expectedIss: options.expectedIss } : {}),
    ...(options.expectedType !== undefined ? { expectedType: options.expectedType } : {}),
    ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
    ...(options.maxAgeMs !== undefined ? { maxAgeMs: options.maxAgeMs } : {}),
    ...(options.clockSkewMs !== undefined ? { clockSkewMs: options.clockSkewMs } : {}),
    ...(options.replayStore !== undefined ? { replayStore: options.replayStore } : {}),
    ...(options.limits !== undefined ? { limits: options.limits } : {}),
  };

  const verified = await verifyEnvelope<T>(
    options.body as string | Uint8Array | GlintEnvelope<T>,
    verifyOpts,
  );
  const actualBinding = verified.envelope.meta?.[GLINT_HTTP_META_KEY];
  if (actualBinding === undefined || !constantTimeStringEqual(actualBinding, expectedBinding)) {
    throw new GlintError(
      GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH,
      'Envelope HTTP method/path binding does not match incoming request',
    );
  }
  return verified;
}
