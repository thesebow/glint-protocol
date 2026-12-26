import { canonicalize, parseStrictJson } from './canonical.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  constantTimeStringEqual,
  generateGlintId,
  utf8Decode,
  utf8Encode,
} from './encoding.js';
import {
  computeEnvelopeDigest,
  createEnvelope,
  serializeEnvelope,
  verifyEnvelope,
} from './envelope.js';
import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import {
  DEFAULT_PARSE_LIMITS,
  GLINT_STREAM_END_TYPE,
  GLINT_VERSION,
  type GlintCursor,
  type GlintEnvelope,
  type GlintMeta,
  type GlintSigningKey,
  type GlintStreamEndData,
  type JsonValue,
  type ParseLimits,
  type VerifiedEnvelope,
  type VerifyEnvelopeOptions,
} from './types.js';

const STREAM_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function isValidSseEventName(name: string): boolean {
  if (name.length === 0 || name.length > 128) {
    return false;
  }
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    if (code === 0x00 || code === 0x0a || code === 0x0d) {
      return false;
    }
  }
  return true;
}

export function encodeCursor(cursor: GlintCursor): string {
  assertValidCursor(cursor);
  return base64UrlEncode(utf8Encode(canonicalize(cursor)));
}

export function decodeCursor(token: string): GlintCursor {
  let parsed: JsonValue;
  try {
    const bytes = base64UrlDecode(token);
    parsed = parseStrictJson(bytes, { maxBytes: 4_096, maxDepth: 4, maxNodes: 32 });
  } catch {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Malformed Glint cursor token');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Glint cursor must be a JSON object');
  }

  const allowed = new Set(['v', 'sid', 'lastSeq', 'lastDigest', 'closed']);
  for (const key of Object.keys(parsed)) {
    if (!allowed.has(key)) {
      throw new GlintError(
        GLINT_ERROR_CODES.INVALID_CURSOR,
        `Unknown field "${key}" in Glint cursor`,
      );
    }
  }

  const candidate: Record<string, unknown> = {
    v: parsed['v'],
    sid: parsed['sid'],
    lastSeq: parsed['lastSeq'],
    lastDigest: parsed['lastDigest'],
    closed: parsed['closed'],
  };
  assertValidCursor(candidate);
  return candidate;
}

function assertValidCursor(cursor: unknown): asserts cursor is GlintCursor {
  if (cursor === null || typeof cursor !== 'object') {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Glint cursor must be an object');
  }
  const rec = cursor as Record<string, unknown>;
  if (rec['v'] !== GLINT_VERSION) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Unsupported Glint cursor version');
  }
  if (typeof rec['sid'] !== 'string' || !STREAM_ID_PATTERN.test(rec['sid'])) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Invalid cursor stream ID');
  }
  if (
    typeof rec['lastSeq'] !== 'number' ||
    !Number.isSafeInteger(rec['lastSeq']) ||
    rec['lastSeq'] < 0
  ) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Invalid cursor lastSeq');
  }
  if (typeof rec['lastDigest'] !== 'string' || !DIGEST_PATTERN.test(rec['lastDigest'])) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Invalid cursor lastDigest');
  }
  if (typeof rec['closed'] !== 'boolean') {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_CURSOR, 'Invalid cursor closed flag');
  }
}

export interface GlintStreamWriterOptions {
  readonly sid?: string;
  readonly iss: string;
  readonly key: GlintSigningKey;
  readonly sub?: string;
  readonly defaultMeta?: GlintMeta;
  readonly limits?: ParseLimits;
  readonly now?: () => number;
}

export interface EmitFrameOptions {
  readonly id?: string;
  readonly sub?: string;
  readonly ts?: number;
  readonly exp?: number;
  readonly meta?: GlintMeta;
}

export interface EmittedFrame<T extends JsonValue = JsonValue> {
  readonly envelope: GlintEnvelope<T>;
  readonly digest: string;
  readonly line: string;
}

export class GlintStreamWriter {
  public readonly sid: string;
  private readonly iss: string;
  private readonly key: GlintSigningKey;
  private readonly sub: string | undefined;
  private readonly defaultMeta: GlintMeta | undefined;
  private readonly limits: ParseLimits | undefined;
  private readonly now: () => number;
  private nextSeq = 0;
  private lastDigest: string | undefined;
  private closed = false;
  private dataFrameCount = 0;

  public constructor(options: GlintStreamWriterOptions) {
    const sid = options.sid ?? generateGlintId('str');
    if (!STREAM_ID_PATTERN.test(sid)) {
      throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Invalid stream ID');
    }
    this.sid = sid;
    this.iss = options.iss;
    this.key = options.key;
    this.sub = options.sub;
    this.defaultMeta = options.defaultMeta;
    this.limits = options.limits;
    this.now = options.now ?? (() => Date.now());
  }

  public get isClosed(): boolean {
    return this.closed;
  }

  public get frameCount(): number {
    return this.nextSeq;
  }

  public async emit<T extends JsonValue>(
    type: string,
    data: T,
    options?: EmitFrameOptions,
  ): Promise<EmittedFrame<T>> {
    if (this.closed) {
      throw new GlintError(
        GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
        'Cannot emit frames after stream has been closed',
      );
    }
    if (type === GLINT_STREAM_END_TYPE) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        `Use close() to emit "${GLINT_STREAM_END_TYPE}" terminal frames`,
      );
    }
    const emitted = await this.emitInternal(type, data, options);
    this.dataFrameCount += 1;
    return emitted;
  }

  public async close(
    reason?: string,
    options?: EmitFrameOptions,
  ): Promise<EmittedFrame<GlintStreamEndData>> {
    if (this.closed) {
      throw new GlintError(
        GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
        'Stream has already been closed',
      );
    }
    const payload: GlintStreamEndData =
      reason !== undefined
        ? { count: this.dataFrameCount, reason }
        : { count: this.dataFrameCount };
    const emitted = await this.emitInternal(GLINT_STREAM_END_TYPE, payload, options);
    this.closed = true;
    return emitted;
  }

  public cursor(): GlintCursor {
    if (this.lastDigest === undefined || this.nextSeq === 0) {
      throw new GlintError(
        GLINT_ERROR_CODES.INVALID_CURSOR,
        'Cannot create cursor before emitting at least one frame',
      );
    }
    return {
      v: GLINT_VERSION,
      sid: this.sid,
      lastSeq: this.nextSeq - 1,
      lastDigest: this.lastDigest,
      closed: this.closed,
    };
  }

  private async emitInternal<T extends JsonValue>(
    type: string,
    data: T,
    options?: EmitFrameOptions,
  ): Promise<EmittedFrame<T>> {
    const seq = this.nextSeq;
    const prev = this.lastDigest;
    const mergedMeta: GlintMeta | undefined =
      this.defaultMeta !== undefined || options?.meta !== undefined
        ? { ...this.defaultMeta, ...options?.meta }
        : undefined;

    const createOpts: {
      id?: string;
      type: string;
      iss: string;
      sub?: string;
      ts: number;
      exp?: number;
      sid: string;
      seq: number;
      prev?: string;
      meta?: GlintMeta;
      data: T;
      key: GlintSigningKey;
      limits?: ParseLimits;
    } = {
      type,
      iss: this.iss,
      ts: options?.ts ?? this.now(),
      sid: this.sid,
      seq,
      data,
      key: this.key,
    };
    if (options?.id !== undefined) createOpts.id = options.id;
    const sub = options?.sub ?? this.sub;
    if (sub !== undefined) createOpts.sub = sub;
    if (options?.exp !== undefined) createOpts.exp = options.exp;
    if (prev !== undefined) createOpts.prev = prev;
    if (mergedMeta !== undefined) createOpts.meta = mergedMeta;
    if (this.limits !== undefined) createOpts.limits = this.limits;

    const envelope = await createEnvelope<T>(createOpts);
    const digest = await computeEnvelopeDigest(envelope, this.limits);
    const line = encodeNdjsonLine(envelope, this.limits);

    this.nextSeq = seq + 1;
    this.lastDigest = digest;

    return { envelope, digest, line };
  }
}

export interface GlintStreamVerifierOptions extends VerifyEnvelopeOptions {
  readonly expectedSid?: string;
  readonly cursor?: GlintCursor | string;
}

export class GlintStreamVerifier {
  private readonly baseOptions: VerifyEnvelopeOptions;
  private sid: string | undefined;
  private expectedSeq: number;
  private expectedPrev: string | undefined;
  private closed: boolean;
  private readonly startedFromGenesis: boolean;
  private dataFrameCount = 0;

  public constructor(options: GlintStreamVerifierOptions) {
    const { expectedSid, cursor, ...verifyOpts } = options;
    this.baseOptions = verifyOpts;

    if (cursor !== undefined) {
      const parsed = typeof cursor === 'string' ? decodeCursor(cursor) : cursor;
      assertValidCursor(parsed);
      if (expectedSid !== undefined && expectedSid !== parsed.sid) {
        throw new GlintError(
          GLINT_ERROR_CODES.STREAM_ID_MISMATCH,
          'Cursor stream ID does not match expectedSid',
        );
      }
      this.sid = parsed.sid;
      this.expectedSeq = parsed.lastSeq + 1;
      this.expectedPrev = parsed.lastDigest;
      this.closed = parsed.closed;
      this.startedFromGenesis = false;
    } else {
      if (expectedSid !== undefined && !STREAM_ID_PATTERN.test(expectedSid)) {
        throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Invalid expectedSid');
      }
      this.sid = expectedSid;
      this.expectedSeq = 0;
      this.expectedPrev = undefined;
      this.closed = false;
      this.startedFromGenesis = true;
    }
  }

  public get streamId(): string | undefined {
    return this.sid;
  }

  public get isClosed(): boolean {
    return this.closed;
  }

  public get lastSeq(): number | undefined {
    return this.expectedSeq > 0 ? this.expectedSeq - 1 : undefined;
  }

  public async verifyFrame<T extends JsonValue = JsonValue>(
    input: string | Uint8Array | GlintEnvelope<T>,
    overrides?: { readonly nowMs?: number },
  ): Promise<VerifiedEnvelope<T>> {
    if (this.closed) {
      throw new GlintError(
        GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
        'Received frame after stream terminal frame',
      );
    }

    const opts: VerifyEnvelopeOptions =
      overrides?.nowMs !== undefined
        ? { ...this.baseOptions, nowMs: overrides.nowMs }
        : this.baseOptions;
    const verified = await verifyEnvelope<T>(input, opts);
    const { envelope, digest } = verified;

    if (envelope.sid === undefined || envelope.seq === undefined) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
        'Stream frame must include "sid" and "seq"',
      );
    }

    if (this.sid === undefined) {
      this.sid = envelope.sid;
    } else if (envelope.sid !== this.sid) {
      throw new GlintError(
        GLINT_ERROR_CODES.STREAM_ID_MISMATCH,
        `Frame sid "${envelope.sid}" does not match stream "${this.sid}"`,
      );
    }

    if (envelope.seq !== this.expectedSeq) {
      throw new GlintError(
        GLINT_ERROR_CODES.SEQUENCE_GAP,
        `Expected stream sequence ${this.expectedSeq}, received ${envelope.seq}`,
        { expected: this.expectedSeq, actual: envelope.seq },
      );
    }

    if (this.expectedSeq === 0) {
      if (envelope.prev !== undefined) {
        throw new GlintError(
          GLINT_ERROR_CODES.CHAIN_BROKEN,
          'Genesis frame (seq=0) must not contain prev digest',
        );
      }
    } else {
      if (
        this.expectedPrev === undefined ||
        envelope.prev === undefined ||
        !constantTimeStringEqual(envelope.prev, this.expectedPrev)
      ) {
        throw new GlintError(
          GLINT_ERROR_CODES.CHAIN_BROKEN,
          `Frame seq=${envelope.seq} prev digest does not match previous frame`,
        );
      }
    }

    if (envelope.type === GLINT_STREAM_END_TYPE) {
      const payload = envelope.data;
      if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
          'Terminal stream frame data must be an object with integer count',
        );
      }
      const count = payload['count'];
      if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
          'Terminal stream frame data.count must be a non-negative safe integer',
        );
      }
      if (this.startedFromGenesis && count !== this.dataFrameCount) {
        throw new GlintError(
          GLINT_ERROR_CODES.CHAIN_BROKEN,
          `Terminal frame count (${count}) does not match verified data frames (${this.dataFrameCount})`,
          { declaredCount: count, observedCount: this.dataFrameCount },
        );
      }
      this.closed = true;
    } else {
      this.dataFrameCount += 1;
    }

    this.expectedSeq += 1;
    this.expectedPrev = digest;

    return verified;
  }

  public assertClosed(): void {
    if (!this.closed) {
      throw new GlintError(
        GLINT_ERROR_CODES.STREAM_TRUNCATED,
        'Stream ended without a verified glint.stream.end terminal frame',
      );
    }
  }

  public cursor(): GlintCursor | undefined {
    if (this.sid === undefined || this.expectedPrev === undefined || this.expectedSeq === 0) {
      return undefined;
    }
    return {
      v: GLINT_VERSION,
      sid: this.sid,
      lastSeq: this.expectedSeq - 1,
      lastDigest: this.expectedPrev,
      closed: this.closed,
    };
  }
}

export function encodeNdjsonLine(envelope: GlintEnvelope, limits?: ParseLimits): string {
  return `${serializeEnvelope(envelope, limits)}\n`;
}

export function encodeSseFrame(
  envelope: GlintEnvelope,
  options?: { readonly event?: string; readonly limits?: ParseLimits },
): string {
  const eventName = options?.event ?? envelope.type;
  if (!isValidSseEventName(eventName)) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'SSE event name must be 1..128 characters without CR/LF/NUL',
    );
  }
  const payload = serializeEnvelope(envelope, options?.limits);
  return `id: ${envelope.id}\nevent: ${eventName}\ndata: ${payload}\n\n`;
}

export interface StreamTransportOptions {
  readonly maxFrameBytes?: number;
  readonly requireClosed?: boolean;
}

export function createNdjsonVerifyStream(
  verifier: GlintStreamVerifier,
  options?: StreamTransportOptions,
): TransformStream<Uint8Array | string, VerifiedEnvelope> {
  const maxFrameBytes = options?.maxFrameBytes ?? DEFAULT_PARSE_LIMITS.maxBytes;
  const requireClosed = options?.requireClosed ?? false;
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'maxFrameBytes must be a positive integer',
    );
  }

  let buffer = '';
  let bufferedBytes = 0;

  return new TransformStream<Uint8Array | string, VerifiedEnvelope>({
    async transform(chunk, controller) {
      const text = typeof chunk === 'string' ? chunk : utf8Decode(chunk);
      let start = 0;

      for (;;) {
        const nl = text.indexOf('\n', start);
        if (nl === -1) {
          const remainder = text.slice(start);
          bufferedBytes += utf8Encode(remainder).byteLength;
          if (bufferedBytes > maxFrameBytes) {
            throw new GlintError(
              GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE,
              'NDJSON frame exceeds maxFrameBytes limit',
              { maxBytes: maxFrameBytes },
            );
          }
          buffer += remainder;
          break;
        }

        const part = text.slice(start, nl);
        const lineBytes = bufferedBytes + utf8Encode(part).byteLength;
        if (lineBytes > maxFrameBytes) {
          throw new GlintError(
            GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE,
            'NDJSON frame exceeds maxFrameBytes limit',
            { maxBytes: maxFrameBytes },
          );
        }

        const rawLine = (buffer + part).replace(/\r$/u, '');
        buffer = '';
        bufferedBytes = 0;
        start = nl + 1;

        if (rawLine.trim().length === 0) {
          continue;
        }
        const verified = await verifier.verifyFrame(rawLine);
        controller.enqueue(verified);
      }
    },
    async flush(controller) {
      const remaining = buffer.replace(/\r$/u, '').trim();
      buffer = '';
      bufferedBytes = 0;
      if (remaining.length > 0) {
        const verified = await verifier.verifyFrame(remaining);
        controller.enqueue(verified);
      }
      if (requireClosed) {
        verifier.assertClosed();
      }
    },
  });
}

export function createSseVerifyStream(
  verifier: GlintStreamVerifier,
  options?: StreamTransportOptions,
): TransformStream<Uint8Array | string, VerifiedEnvelope> {
  const maxFrameBytes = options?.maxFrameBytes ?? DEFAULT_PARSE_LIMITS.maxBytes;
  const requireClosed = options?.requireClosed ?? false;
  if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'maxFrameBytes must be a positive integer',
    );
  }

  let lineBuffer = '';
  let dataLines: string[] = [];
  let eventBytes = 0;

  async function dispatchEvent(
    controller: TransformStreamDefaultController<VerifiedEnvelope>,
  ): Promise<void> {
    if (dataLines.length === 0) {
      return;
    }
    const payload = dataLines.join('\n');
    dataLines = [];
    eventBytes = 0;
    const verified = await verifier.verifyFrame(payload);
    controller.enqueue(verified);
  }

  async function processLine(
    rawLine: string,
    controller: TransformStreamDefaultController<VerifiedEnvelope>,
  ): Promise<void> {
    const line = rawLine.replace(/\r$/u, '');
    if (line === '') {
      await dispatchEvent(controller);
      return;
    }
    if (line.startsWith(':')) {
      // SSE comment/heartbeat line.
      return;
    }
    if (line.startsWith('data:')) {
      const value = line.startsWith('data: ') ? line.slice(6) : line.slice(5);
      eventBytes += utf8Encode(value).byteLength + 1;
      if (eventBytes > maxFrameBytes) {
        throw new GlintError(
          GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE,
          'SSE event exceeds maxFrameBytes limit',
          { maxBytes: maxFrameBytes },
        );
      }
      dataLines.push(value);
    }
  }

  return new TransformStream<Uint8Array | string, VerifiedEnvelope>({
    async transform(chunk, controller) {
      const text = typeof chunk === 'string' ? chunk : utf8Decode(chunk);
      let start = 0;

      for (;;) {
        const nl = text.indexOf('\n', start);
        if (nl === -1) {
          const remainder = text.slice(start);
          if (
            utf8Encode(lineBuffer).byteLength + utf8Encode(remainder).byteLength >
            maxFrameBytes
          ) {
            throw new GlintError(
              GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE,
              'SSE line exceeds maxFrameBytes limit',
              { maxBytes: maxFrameBytes },
            );
          }
          lineBuffer += remainder;
          break;
        }
        const line = lineBuffer + text.slice(start, nl);
        lineBuffer = '';
        start = nl + 1;
        await processLine(line, controller);
      }
    },
    async flush(controller) {
      if (lineBuffer.length > 0) {
        const tail = lineBuffer;
        lineBuffer = '';
        await processLine(tail, controller);
      }
      await dispatchEvent(controller);
      if (requireClosed) {
        verifier.assertClosed();
      }
    },
  });
}
