import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import {
  base64UrlEncode,
  computeEnvelopeDigest,
  createEnvelope,
  encodeCursor,
  generateEd25519KeyPair,
  GlintStreamWriter,
  importHs256Key,
  serializeEnvelope,
  signHttpRequest,
  utf8Encode,
} from '../dist/index.js';

const FIXED_NOW = 1_760_000_000_000;
const TEST_SECRET = base64UrlEncode(utf8Encode('glint-conformance-test-key-00001'));
const EXPIRED_SECRET = base64UrlEncode(utf8Encode('glint-conformance-expired-k00002'));

async function main() {
  const hs = await importHs256Key(TEST_SECRET, 'test-hs256-v1');
  const expiredHs = await importHs256Key(EXPIRED_SECRET, 'test-expired-v1', {
    expiresAt: FIXED_NOW - 120_000,
  });
  const ed = await generateEd25519KeyPair('test-ed25519-v1');

  const hsValid = await createEnvelope({
    id: 'evt_hs_valid_001',
    type: 'billing.invoice.paid',
    iss: 'https://issuer.example.test',
    sub: 'acct_42',
    ts: FIXED_NOW,
    exp: FIXED_NOW + 60_000,
    data: { amount: 4900, currency: 'USD', paid: true, tags: ['pro', 'annual'] },
    meta: { trace: 'trc_001' },
    key: hs.signingKey,
  });
  const hsValidDigest = await computeEnvelopeDigest(hsValid);
  const hsValidSerialized = serializeEnvelope(hsValid);

  // Valid envelope serialized with reordered keys & whitespace to prove GCJ-1 invariance across proxies.
  const hsReordered = JSON.stringify(
    {
      sig: hsValid.sig,
      data: { tags: ['pro', 'annual'], paid: true, currency: 'USD', amount: 4900 },
      meta: { trace: 'trc_001' },
      kid: hsValid.kid,
      alg: hsValid.alg,
      exp: hsValid.exp,
      ts: hsValid.ts,
      sub: hsValid.sub,
      iss: hsValid.iss,
      type: hsValid.type,
      id: hsValid.id,
      v: hsValid.v,
    },
    null,
    2,
  );

  const hsTampered = serializeEnvelope({
    ...hsValid,
    data: { amount: 1, currency: 'USD', paid: true, tags: ['pro', 'annual'] },
  });

  const edValid = await createEnvelope({
    id: 'evt_ed_valid_001',
    type: 'agent.message.delta',
    iss: 'https://agent.example.test',
    ts: FIXED_NOW,
    data: { token: 'Hello', index: 0 },
    key: ed.signingKey,
  });
  const edValidDigest = await computeEnvelopeDigest(edValid);

  const expiredKeyEnv = await createEnvelope({
    id: 'evt_exp_key_001',
    type: 'audit.ping',
    iss: 'https://issuer.example.test',
    ts: FIXED_NOW - 180_000,
    data: { ok: true },
    key: expiredHs.signingKey,
  });

  const expiredEnv = await createEnvelope({
    id: 'evt_expired_001',
    type: 'audit.ping',
    iss: 'https://issuer.example.test',
    ts: FIXED_NOW - 120_000,
    exp: FIXED_NOW - 60_000,
    data: { ok: true },
    key: hs.signingKey,
  });

  const futureEnv = await createEnvelope({
    id: 'evt_future_001',
    type: 'audit.ping',
    iss: 'https://issuer.example.test',
    ts: FIXED_NOW + 120_000,
    data: { ok: true },
    key: hs.signingKey,
  });

  // Stream vectors
  const writer = new GlintStreamWriter({
    sid: 'str_conformance_001',
    iss: 'https://stream.example.test',
    key: ed.signingKey,
    now: () => FIXED_NOW,
  });
  const f0 = await writer.emit('ai.token', { text: 'Glint' }, { id: 'frm_000' });
  const cursorAfterF0 = encodeCursor(writer.cursor());
  const f1 = await writer.emit('ai.token', { text: ' Protocol' }, { id: 'frm_001' });
  const fEnd = await writer.close('completed', { id: 'frm_002' });

  // Broken chain frame: valid signature on seq=1, but wrong prev digest.
  const brokenPrev = await createEnvelope({
    id: 'frm_broken_001',
    type: 'ai.token',
    iss: 'https://stream.example.test',
    ts: FIXED_NOW,
    sid: 'str_conformance_001',
    seq: 1,
    prev: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    data: { text: 'spliced' },
    key: ed.signingKey,
  });

  // HTTP binding vectors
  const signedHttp = await signHttpRequest({
    method: 'POST',
    url: 'https://api.example.test/webhooks/billing?version=2',
    id: 'http_001',
    type: 'billing.charge.succeeded',
    iss: 'https://payments.example.test',
    ts: FIXED_NOW,
    data: { chargeId: 'ch_99', cents: 1500 },
    key: hs.signingKey,
  });
  const signedHttpDigest = await computeEnvelopeDigest(signedHttp.envelope);

  const suite = {
    version: 1,
    keys: [
      { kid: 'test-hs256-v1', alg: 'HS256', secret: TEST_SECRET },
      {
        kid: 'test-expired-v1',
        alg: 'HS256',
        secret: EXPIRED_SECRET,
        expiresAt: FIXED_NOW - 120_000,
      },
      { kid: 'test-ed25519-v1', alg: 'Ed25519', publicKeySpki: ed.publicKeySpki },
    ],
    canonicalization: [
      {
        name: 'sorts keys by UTF-16 code units and removes whitespace',
        input: ' { "z": 1, "a": { "b": true, "A": -0 }, "arr": [ 3, 2, 1 ] } ',
        expectedCanonical: '{"a":{"A":0,"b":true},"arr":[3,2,1],"z":1}',
      },
      {
        name: 'preserves unicode and escapes control characters',
        input: '{"emoji":"⚡","line":"a\\nb\\t\\"c\\""}',
        expectedCanonical: '{"emoji":"⚡","line":"a\\nb\\t\\"c\\""}',
      },
      {
        name: 'rejects __proto__ key',
        input: '{"__proto__":{"admin":true}}',
        expectedError: 'FORBIDDEN_KEY',
      },
      {
        name: 'rejects constructor key',
        input: '{"nested":{"constructor":"bad"}}',
        expectedError: 'FORBIDDEN_KEY',
      },
      {
        name: 'rejects duplicate keys',
        input: '{"role":"user","role":"admin"}',
        expectedError: 'MALFORMED_JSON',
      },
      {
        name: 'rejects excessive nesting depth',
        input: '[[[[[[1]]]]]]',
        limits: { maxDepth: 4 },
        expectedError: 'DEPTH_LIMIT_EXCEEDED',
      },
      {
        name: 'rejects payload exceeding maxBytes',
        input: '{"a":"0123456789abcdef"}',
        limits: { maxBytes: 10 },
        expectedError: 'PAYLOAD_TOO_LARGE',
      },
    ],
    envelopes: [
      {
        name: 'verifies valid HS256 envelope',
        envelope: hsValidSerialized,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedIss: 'https://issuer.example.test',
        expectedType: 'billing.invoice.paid',
        expectedDigest: hsValidDigest,
      },
      {
        name: 'verifies reordered/pretty-printed HS256 envelope across JSON proxy',
        envelope: hsReordered,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedDigest: hsValidDigest,
      },
      {
        name: 'verifies valid Ed25519 envelope',
        envelope: serializeEnvelope(edValid),
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        expectedDigest: edValidDigest,
      },
      {
        name: 'rejects tampered payload',
        envelope: hsTampered,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'INVALID_SIGNATURE',
      },
      {
        name: 'rejects algorithm mismatch (HS256 envelope when only Ed25519 allowed)',
        envelope: hsValidSerialized,
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'ALG_MISMATCH',
      },
      {
        name: 'rejects expired envelope',
        envelope: serializeEnvelope(expiredEnv),
        algorithms: ['HS256'],
        nowMs: FIXED_NOW,
        expectedError: 'EXPIRED',
      },
      {
        name: 'rejects future envelope beyond clock skew',
        envelope: serializeEnvelope(futureEnv),
        algorithms: ['HS256'],
        nowMs: FIXED_NOW,
        expectedError: 'CLOCK_SKEW',
      },
      {
        name: 'rejects expired verification key',
        envelope: serializeEnvelope(expiredKeyEnv),
        algorithms: ['HS256'],
        nowMs: FIXED_NOW,
        maxAgeMs: null,
        expectedError: 'KEY_EXPIRED',
      },
      {
        name: 'rejects duplicate envelope replay',
        envelope: hsValidSerialized,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        replayTwice: true,
        expectedError: 'REPLAY_DETECTED',
      },
      {
        name: 'rejects unknown top-level envelope field',
        envelope: hsValidSerialized.replace(/\}$/, ',"extra":"injected"}'),
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'MALFORMED_ENVELOPE',
      },
    ],
    streams: [
      {
        name: 'verifies complete hash-chained Ed25519 stream with terminal closure',
        frames: [
          serializeEnvelope(f0.envelope),
          serializeEnvelope(f1.envelope),
          serializeEnvelope(fEnd.envelope),
        ],
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        requireClosed: true,
        expectedFinalDigest: fEnd.digest,
      },
      {
        name: 'resumes stream verification from signed cursor anchor',
        frames: [serializeEnvelope(f1.envelope), serializeEnvelope(fEnd.envelope)],
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        cursor: cursorAfterF0,
        requireClosed: true,
        expectedFinalDigest: fEnd.digest,
      },
      {
        name: 'detects dropped frame (sequence gap)',
        frames: [serializeEnvelope(f0.envelope), serializeEnvelope(fEnd.envelope)],
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'SEQUENCE_GAP',
      },
      {
        name: 'detects spliced frame with broken prev digest',
        frames: [serializeEnvelope(f0.envelope), serializeEnvelope(brokenPrev)],
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'CHAIN_BROKEN',
      },
      {
        name: 'detects silent stream truncation when requireClosed is set',
        frames: [serializeEnvelope(f0.envelope), serializeEnvelope(f1.envelope)],
        algorithms: ['Ed25519'],
        nowMs: FIXED_NOW + 1_000,
        requireClosed: true,
        expectedError: 'STREAM_TRUNCATED',
      },
    ],
    http: [
      {
        name: 'verifies matching HTTP method and path binding',
        method: 'post',
        url: '/webhooks/billing?version=2',
        body: signedHttp.body,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedDigest: signedHttpDigest,
      },
      {
        name: 'rejects cross-endpoint HTTP replay',
        method: 'POST',
        url: '/webhooks/admin?version=2',
        body: signedHttp.body,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'HTTP_BINDING_MISMATCH',
      },
      {
        name: 'rejects HTTP method swap',
        method: 'DELETE',
        url: '/webhooks/billing?version=2',
        body: signedHttp.body,
        algorithms: ['HS256'],
        nowMs: FIXED_NOW + 1_000,
        expectedError: 'HTTP_BINDING_MISMATCH',
      },
    ],
  };

  await writeFile(
    resolve(process.cwd(), 'conformance', 'vectors.json'),
    `${JSON.stringify(suite, null, 2)}\n`,
    'utf8',
  );
  console.log('Generated conformance/vectors.json successfully.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
