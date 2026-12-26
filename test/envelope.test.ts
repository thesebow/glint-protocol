import { describe, expect, it } from 'vitest';
import {
  computeEnvelopeDigest,
  createEnvelope,
  generateEd25519KeyPair,
  generateHs256Key,
  GLINT_ERROR_CODES,
  inspectEnvelope,
  KeyRing,
  MemoryReplayStore,
  serializeEnvelope,
  verifyEnvelope,
} from '../src/index.js';

describe('Glint envelopes', () => {
  it('creates, serializes, inspects, and verifies HS256 and Ed25519 envelopes', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('key-hs');
    const ed = await generateEd25519KeyPair('key-ed');
    const ring = new KeyRing([hs.verificationKey, ed.verificationKey]);

    const hsEnv = await createEnvelope({
      type: 'order.created',
      iss: 'https://shop.example',
      sub: 'ord_123',
      ts: now,
      exp: now + 60_000,
      meta: { env: 'prod' },
      data: { total: 99.5, items: ['book', 'pen'] },
      key: hs.signingKey,
    });

    const wire = serializeEnvelope(hsEnv);
    const inspected = await inspectEnvelope(wire);
    expect(inspected.verified).toBe(false);
    expect(inspected.kid).toBe('key-hs');
    expect(inspected.digest).toBe(await computeEnvelopeDigest(hsEnv));

    const verified = await verifyEnvelope<{ total: number; items: string[] }>(wire, {
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      expectedIss: 'https://shop.example',
      expectedType: 'order.created',
      nowMs: now + 5_000,
      replayStore: new MemoryReplayStore(),
    });
    expect(verified.envelope.data.total).toBe(99.5);
    expect(verified.digest).toBe(inspected.digest);

    // Ed25519 roundtrip with reordered JSON keys.
    const edEnv = await createEnvelope({
      type: 'event.ping',
      iss: 'https://edge.example',
      ts: now,
      data: { b: 2, a: 1 },
      key: ed.signingKey,
    });
    const reordered = JSON.stringify({
      sig: edEnv.sig,
      data: { a: 1, b: 2 },
      kid: edEnv.kid,
      alg: edEnv.alg,
      ts: edEnv.ts,
      iss: edEnv.iss,
      type: edEnv.type,
      id: edEnv.id,
      v: edEnv.v,
    });
    const edVerified = await verifyEnvelope(reordered, {
      resolveKey: ring.asResolver(),
      algorithms: ['Ed25519'],
      nowMs: now + 1_000,
    });
    expect(edVerified.envelope.id).toBe(edEnv.id);
  });

  it('rejects issuer mismatch, type mismatch, and expired keys', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('key-exp', { expiresAt: now - 100_000 });
    const ring = new KeyRing([hs.verificationKey]);
    const env = await createEnvelope({
      type: 'task.done',
      iss: 'https://a.example',
      ts: now - 150_000,
      data: { ok: true },
      key: hs.signingKey,
    });

    await expect(
      verifyEnvelope(env, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        expectedIss: 'https://b.example',
        nowMs: now,
        maxAgeMs: null,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.ISSUER_MISMATCH });

    await expect(
      verifyEnvelope(env, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        expectedType: ['task.failed'],
        nowMs: now,
        maxAgeMs: null,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.TYPE_MISMATCH });

    await expect(
      verifyEnvelope(env, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
        maxAgeMs: null,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.KEY_EXPIRED });
  });

  it('rejects malformed envelopes, missing keys, invalid replay options, and prunes expired replay entries', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('k-valid');
    const ring = new KeyRing([hs.verificationKey]);
    const env = await createEnvelope({
      type: 'job.run',
      iss: 'https://svc.test',
      ts: now,
      data: { ok: true },
      key: hs.signingKey,
    });

    await expect(
      verifyEnvelope(env, { resolveKey: ring.asResolver(), algorithms: [] }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.UNSUPPORTED_ALGORITHM });

    await expect(
      verifyEnvelope('[]', { resolveKey: ring.asResolver(), algorithms: ['HS256'] }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      verifyEnvelope(JSON.stringify({ ...env, v: 2 }), {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.UNSUPPORTED_VERSION });

    await expect(
      verifyEnvelope(JSON.stringify({ ...env, alg: 'RS256' }), {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.UNSUPPORTED_ALGORITHM });

    await expect(
      verifyEnvelope(JSON.stringify({ ...env, kid: 'unknown-kid' }), {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.KEY_NOT_FOUND });

    await expect(
      verifyEnvelope(env, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
        clockSkewMs: -1,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      verifyEnvelope(env, {
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now,
        maxAgeMs: -1,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      createEnvelope({
        type: 'job.run',
        iss: 'https://svc.test',
        ts: now,
        exp: now - 1,
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      createEnvelope({
        type: 'job.run',
        iss: 'https://svc.test',
        ts: now,
        sid: 'str_1',
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      createEnvelope({
        type: 'job.run',
        iss: 'https://svc.test',
        ts: now,
        sid: 'str_1',
        seq: 0,
        prev: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      createEnvelope({
        type: 'job.run',
        iss: 'https://svc.test',
        ts: now,
        sid: 'str_1',
        seq: 1,
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    await expect(
      createEnvelope({
        type: 'job.run',
        iss: 'https://svc.test',
        ts: now,
        meta: { 'bad key!': 'v' },
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.MALFORMED_ENVELOPE });

    const store = new MemoryReplayStore();
    expect(() => new MemoryReplayStore({ maxEntries: 0 })).toThrow();
    expect(store.checkAndRecord('k1', 1_000, now)).toBe(true);
    expect(store.pruneExpired(now + 2_000)).toBe(1);
    store.clear();
    expect(store.size).toBe(0);
  });
});
