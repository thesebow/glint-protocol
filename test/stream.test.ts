import { describe, expect, it } from 'vitest';
import {
  createNdjsonVerifyStream,
  createSseVerifyStream,
  decodeCursor,
  encodeCursor,
  encodeSseFrame,
  generateEd25519KeyPair,
  GLINT_ERROR_CODES,
  GlintStreamVerifier,
  GlintStreamWriter,
  KeyRing,
  utf8Encode,
  type VerifiedEnvelope,
} from '../src/index.js';

async function collectStream(
  chunks: readonly (string | Uint8Array)[],
  transform: TransformStream<Uint8Array | string, VerifiedEnvelope>,
): Promise<VerifiedEnvelope[]> {
  const readable = new ReadableStream<Uint8Array | string>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
  const reader = readable.pipeThrough(transform).getReader();
  const out: VerifiedEnvelope[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    out.push(value);
  }
  return out;
}

describe('Glint hash-chained streams, cursors, NDJSON, and SSE', () => {
  it('emits and verifies a complete stream and supports cursor resumption', async () => {
    const now = 1_760_000_000_000;
    const ed = await generateEd25519KeyPair('stream-k1');
    const ring = new KeyRing([ed.verificationKey]);

    const writer = new GlintStreamWriter({
      sid: 'str_demo_1',
      iss: 'https://stream.example',
      key: ed.signingKey,
      now: () => now,
    });

    const f0 = await writer.emit('chunk', { text: 'Hello' });
    const cursorToken = encodeCursor(writer.cursor());
    const decoded = decodeCursor(cursorToken);
    expect(decoded.sid).toBe('str_demo_1');
    expect(decoded.lastSeq).toBe(0);
    expect(decoded.lastDigest).toBe(f0.digest);
    expect(decoded.closed).toBe(false);

    const f1 = await writer.emit('chunk', { text: ' World' });
    const fEnd = await writer.close('done');

    // Full verification from genesis.
    const fullVerifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 500,
    });
    const verified0 = await fullVerifier.verifyFrame(f0.line);
    const verified1 = await fullVerifier.verifyFrame(f1.line);
    const verifiedEnd = await fullVerifier.verifyFrame(fEnd.line);
    expect(verified0.envelope.seq).toBe(0);
    expect(verified1.envelope.prev).toBe(verified0.digest);
    expect(verifiedEnd.envelope.type).toBe('glint.stream.end');
    expect(() => {
      fullVerifier.assertClosed();
    }).not.toThrow();

    // Resumed verification from encoded cursor.
    const resumedVerifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 500,
      cursor: cursorToken,
    });
    await resumedVerifier.verifyFrame(f1.line);
    await resumedVerifier.verifyFrame(fEnd.line);
    expect(resumedVerifier.isClosed).toBe(true);
    expect(resumedVerifier.lastSeq).toBe(2);
  });

  it('verifies chunked NDJSON streams over Web TransformStream', async () => {
    const now = 1_760_000_000_000;
    const ed = await generateEd25519KeyPair('ndjson-k1');
    const ring = new KeyRing([ed.verificationKey]);
    const writer = new GlintStreamWriter({
      iss: 'https://nd.example',
      key: ed.signingKey,
      now: () => now,
    });

    const f0 = await writer.emit('log', { msg: 'a' });
    const f1 = await writer.emit('log', { msg: 'b' });
    const end = await writer.close();

    const fullPayload = `${f0.line}${f1.line}${end.line}`;
    // Split mid-JSON across multiple Uint8Array chunks.
    const cut1 = Math.floor(fullPayload.length / 3);
    const cut2 = Math.floor((fullPayload.length * 2) / 3);
    const chunks = [
      utf8Encode(fullPayload.slice(0, cut1)),
      utf8Encode(fullPayload.slice(cut1, cut2)),
      utf8Encode(fullPayload.slice(cut2)),
    ];

    const verifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 500,
    });
    const frames = await collectStream(
      chunks,
      createNdjsonVerifyStream(verifier, { requireClosed: true }),
    );
    expect(frames).toHaveLength(3);
    expect(verifier.isClosed).toBe(true);
  });

  it('verifies SSE streams with heartbeats and detects truncation', async () => {
    const now = 1_760_000_000_000;
    const ed = await generateEd25519KeyPair('sse-k1');
    const ring = new KeyRing([ed.verificationKey]);
    const writer = new GlintStreamWriter({
      iss: 'https://sse.example',
      key: ed.signingKey,
      now: () => now,
    });

    const f0 = await writer.emit('token', { t: 'hi' });
    const end = await writer.close();

    const ssePayload = `: heartbeat\n\n${encodeSseFrame(f0.envelope)}${encodeSseFrame(end.envelope)}`;
    const verifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 100,
    });
    const frames = await collectStream(
      [ssePayload.slice(0, 40), ssePayload.slice(40)],
      createSseVerifyStream(verifier, { requireClosed: true }),
    );
    expect(frames).toHaveLength(2);

    // Truncated stream without terminal frame must fail when requireClosed is true.
    const truncVerifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 100,
    });
    await expect(
      collectStream(
        [encodeSseFrame(f0.envelope)],
        createSseVerifyStream(truncVerifier, { requireClosed: true }),
      ),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.STREAM_TRUNCATED });
  });

  it('enforces writer lifecycle, cursor validation, stream ID matching, and SSE byte bounds', async () => {
    const now = 1_760_000_000_000;
    const ed = await generateEd25519KeyPair('sse-bounds');
    const ring = new KeyRing([ed.verificationKey]);
    const writer = new GlintStreamWriter({
      sid: 'str_life_1',
      iss: 'https://life.example',
      sub: 'topic-1',
      defaultMeta: { origin: 'edge' },
      key: ed.signingKey,
      now: () => now,
    });

    expect(() => writer.cursor()).toThrow();
    await expect(writer.emit('glint.stream.end', { count: 0 })).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
    });

    const f0 = await writer.emit('ev', { n: 0 });
    expect(writer.frameCount).toBe(1);
    const end = await writer.close();
    expect(writer.isClosed).toBe(true);
    await expect(writer.emit('ev', { n: 1 })).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
    });
    await expect(writer.close()).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
    });

    const verifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      expectedSid: 'str_other',
      nowMs: now,
    });
    expect(verifier.cursor()).toBeUndefined();
    expect(verifier.lastSeq).toBeUndefined();
    await expect(verifier.verifyFrame(f0.envelope)).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.STREAM_ID_MISMATCH,
    });

    // Cursor mismatch with expectedSid.
    expect(
      () =>
        new GlintStreamVerifier({
          resolveKey: ring.asResolver(),
          algorithms: ['Ed25519'],
          expectedSid: 'str_wrong',
          cursor: encodeCursor(writer.cursor()),
        }),
    ).toThrow();

    // SSE oversized event DoS guard.
    const sseVerifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now,
    });
    await expect(
      collectStream(
        [`data: ${'a'.repeat(1_024)}\n\n`],
        createSseVerifyStream(sseVerifier, { maxFrameBytes: 256 }),
      ),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE });

    // Valid SSE stream without trailing newline still flushes cleanly.
    const flushVerifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now,
    });
    const sseNoTail = `${encodeSseFrame(f0.envelope)}${encodeSseFrame(end.envelope).trimEnd()}`;
    const flushed = await collectStream(
      [sseNoTail],
      createSseVerifyStream(flushVerifier, { requireClosed: true }),
    );
    expect(flushed).toHaveLength(2);
    expect(flushVerifier.cursor()?.closed).toBe(true);
  });
});
