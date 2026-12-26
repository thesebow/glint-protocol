import { describe, expect, it } from 'vitest';
import {
  createEnvelope,
  createNdjsonVerifyStream,
  decodeCursor,
  encodeSseFrame,
  generateEd25519KeyPair,
  generateHs256Key,
  GLINT_ERROR_CODES,
  GlintStreamVerifier,
  GlintStreamWriter,
  KeyRing,
  MemoryReplayStore,
  serializeEnvelope,
  verifyEnvelope,
} from '../src/index.js';

describe('adversarial security properties', () => {
  it('blocks JWT-class algorithm confusion attacks', async () => {
    const now = 1_760_000_000_000;
    const ed = await generateEd25519KeyPair('shared-kid');
    const hs = await generateHs256Key('shared-kid');
    const ring = new KeyRing([ed.verificationKey]);

    // Attacker signs an HS256 envelope claiming the Ed25519 key's kid.
    const forgedHs = await createEnvelope({
      type: 'admin.escalate',
      iss: 'https://attacker.test',
      ts: now,
      data: { role: 'root' },
      key: hs.signingKey,
    });

    await expect(
      verifyEnvelope(forgedHs, {
        resolveKey: ring.asResolver(),
        algorithms: ['Ed25519', 'HS256'],
        nowMs: now,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.ALG_MISMATCH });
  });

  it('prevents unauthenticated callers from polluting the replay store', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('k-replay');
    const attacker = await generateHs256Key('k-replay');
    const ring = new KeyRing([hs.verificationKey]);
    const replayStore = new MemoryReplayStore();

    const legitimate = await createEnvelope({
      id: 'evt_shared_id',
      type: 'transfer.execute',
      iss: 'https://bank.test',
      ts: now,
      data: { amount: 100 },
      key: hs.signingKey,
    });

    const forgedSameId = await createEnvelope({
      id: 'evt_shared_id',
      type: 'transfer.execute',
      iss: 'https://bank.test',
      ts: now,
      data: { amount: 999_999 },
      key: attacker.signingKey,
    });

    // Attacker submits forged message with the legitimate ID first.
    await expect(
      verifyEnvelope(forgedSameId, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
        replayStore,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.INVALID_SIGNATURE });

    // Replay store must still be empty so the real message is NOT DoS'd.
    expect(replayStore.size).toBe(0);

    const ok = await verifyEnvelope(legitimate, {
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      nowMs: now,
      replayStore,
    });
    expect(ok.envelope.data).toEqual({ amount: 100 });

    // Second submission of the legitimate message MUST be blocked as a replay.
    await expect(
      verifyEnvelope(legitimate, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now + 100,
        replayStore,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.REPLAY_DETECTED });
  });

  it('bounds MemoryReplayStore size under flood attempts', () => {
    const store = new MemoryReplayStore({ maxEntries: 3 });
    const now = 1_760_000_000_000;
    expect(store.checkAndRecord('a', 60_000, now)).toBe(true);
    expect(store.checkAndRecord('b', 60_000, now)).toBe(true);
    expect(store.checkAndRecord('c', 60_000, now)).toBe(true);
    expect(store.checkAndRecord('d', 60_000, now)).toBe(true);
    expect(store.size).toBe(3);
  });

  it('blocks unbounded NDJSON line-buffer DoS attacks', async () => {
    const hs = await generateHs256Key('dos-k1');
    const ring = new KeyRing([hs.verificationKey]);
    const verifier = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
    });

    const stream = new ReadableStream<string>({
      start(controller) {
        controller.enqueue('x'.repeat(2_048));
        controller.close();
      },
    });
    const reader = stream
      .pipeThrough(createNdjsonVerifyStream(verifier, { maxFrameBytes: 512 }))
      .getReader();

    await expect(reader.read()).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE,
    });
  });

  it('rejects stream reordering, post-close frames, and forged terminal frame counts', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('stream-sec');
    const ring = new KeyRing([hs.verificationKey]);
    const writer = new GlintStreamWriter({
      sid: 'str_sec_1',
      iss: 'https://sec.test',
      key: hs.signingKey,
      now: () => now,
    });
    const f0 = await writer.emit('step', { n: 0 });
    const f1 = await writer.emit('step', { n: 1 });
    const fEnd = await writer.close();

    // Out-of-order frames.
    const vReorder = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      nowMs: now,
    });
    await expect(vReorder.verifyFrame(f1.envelope)).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.SEQUENCE_GAP,
    });

    // Post-close frame injection.
    const vClosed = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      nowMs: now,
    });
    await vClosed.verifyFrame(f0.envelope);
    await vClosed.verifyFrame(f1.envelope);
    await vClosed.verifyFrame(fEnd.envelope);
    await expect(vClosed.verifyFrame(f0.envelope)).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.STREAM_ALREADY_CLOSED,
    });

    // Forged terminal count mismatch.
    const badEnd = await createEnvelope({
      type: 'glint.stream.end',
      iss: 'https://sec.test',
      ts: now,
      sid: 'str_sec_1',
      seq: 1,
      prev: f0.digest,
      data: { count: 99 },
      key: hs.signingKey,
    });
    const vBadCount = new GlintStreamVerifier({
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      nowMs: now,
    });
    await vBadCount.verifyFrame(f0.envelope);
    await expect(vBadCount.verifyFrame(badEnd)).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.CHAIN_BROKEN,
    });
  });

  it('rejects SSE header injection, corrupted cursors, and unknown top-level fields', async () => {
    const hs = await generateHs256Key('hdr-k1');
    const env = await createEnvelope({
      type: 'msg.send',
      iss: 'https://app.test',
      data: { ok: true },
      key: hs.signingKey,
    });

    expect(() => encodeSseFrame(env, { event: 'ok\ndata: forged' })).toThrow();
    expect(() => decodeCursor('not-valid-cursor!')).toThrow();

    const injected = serializeEnvelope(env).replace(/\}$/u, ',"admin":true}');
    await expect(
      verifyEnvelope(injected, {
        resolveKey: new KeyRing([hs.verificationKey]).asResolver(),
        algorithms: ['HS256'],
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });
  });
});
