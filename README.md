# Glint Protocol (`glint-protocol`)

Zero-dependency, cryptographically verifiable JSON envelope and tamper-evident, resumable hash-chained event-stream protocol (`glint/1`).

Built on standard Web APIs (`crypto.subtle`, `TransformStream`, `TextEncoder`) for Node.js 22+, Deno, Bun, Cloudflare Workers, and modern browsers.

## Why Glint?

- **Survives JSON re-serialization**: Deterministic Glint Canonical JSON (`GCJ-1`, RFC 8785-compatible) means envelopes verify across API gateways, queues, and proxies without fragile raw-body byte preservation.
- **No algorithm confusion**: Verifiers require an explicit `algorithms` allowlist and `KeyRing` pins every `kid` to a single algorithm (`HS256` or `Ed25519`).
- **Tamper-evident streaming**: Hash-chained NDJSON and SSE streams (`sid`, contiguous `seq`, SHA-256 `prev`, terminal `glint.stream.end`) immediately catch dropped, reordered, spliced, or silently truncated frames.
- **Resumable checkpoints**: Compact, verifiable `GlintCursor` tokens allow consumers to resume stream verification from any verified frame without replaying history.
- **Hardened parser and transport**: Rejects prototype-pollution keys (`__proto__`, `constructor`, `prototype`), duplicate JSON keys, unknown envelope fields, excessive depth/node counts, and unbounded stream line buffers.
- **HTTP request binding**: Binds canonical HTTP method and request target into the signed envelope (`meta["glint.http"]`) to prevent cross-endpoint webhook replay.
- **Cross-language conformance**: Formal specification in [SPEC.md](./SPEC.md) and machine-readable test vectors in [conformance/vectors.json](./conformance/vectors.json).

## Installation

```bash
npm install glint-protocol
```

Requirements: Node.js `>= 22.0.0` (or any runtime implementing Web Crypto `Ed25519` / `HMAC` and `TransformStream`).

## Quick Start

### Signed Envelopes (Ed25519 / HS256)

```ts
import {
  createEnvelope,
  generateEd25519KeyPair,
  KeyRing,
  MemoryReplayStore,
  serializeEnvelope,
  verifyEnvelope,
} from 'glint-protocol';

const { signingKey, verificationKey } = await generateEd25519KeyPair('issuer-2026-01');
const ring = new KeyRing([verificationKey]);
const replayStore = new MemoryReplayStore();

const envelope = await createEnvelope({
  type: 'billing.invoice.paid',
  iss: 'https://billing.example.com',
  sub: 'acct_42',
  exp: Date.now() + 60_000,
  data: { invoiceId: 'inv_101', amountCents: 4900, currency: 'USD' },
  key: signingKey,
});

const wire = serializeEnvelope(envelope);

const verified = await verifyEnvelope<{ invoiceId: string; amountCents: number }>(wire, {
  resolveKey: ring.asResolver(),
  algorithms: ['Ed25519'],
  expectedIss: 'https://billing.example.com',
  expectedType: 'billing.invoice.paid',
  replayStore,
});

console.log(verified.envelope.data.invoiceId, verified.digest);
```

### Tamper-Evident Hash-Chained Streams & Resumable Cursors

```ts
import {
  createNdjsonVerifyStream,
  encodeCursor,
  generateEd25519KeyPair,
  GlintStreamVerifier,
  GlintStreamWriter,
  KeyRing,
} from 'glint-protocol';

const { signingKey, verificationKey } = await generateEd25519KeyPair('stream-key-1');
const writer = new GlintStreamWriter({
  iss: 'https://agent.example.com',
  key: signingKey,
});

const frame0 = await writer.emit('ai.token', { text: 'Hello' });
const checkpoint = encodeCursor(writer.cursor()); // persist to resume later
const frame1 = await writer.emit('ai.token', { text: ' world' });
const end = await writer.close('completed');

const ring = new KeyRing([verificationKey]);
const verifier = new GlintStreamVerifier({
  resolveKey: ring.asResolver(),
  algorithms: ['Ed25519'],
  cursor: checkpoint, // resumes at seq=1 anchored to frame0's digest
});

await verifier.verifyFrame(frame1.line);
await verifier.verifyFrame(end.line);
verifier.assertClosed(); // throws STREAM_TRUNCATED if terminal frame is missing
```

Both `createNdjsonVerifyStream(verifier, { requireClosed: true })` and `createSseVerifyStream(verifier, { requireClosed: true })` work directly with standard Web `ReadableStream.pipeThrough(...)`.

### HTTP Webhook Binding

```ts
import { generateHs256Key, KeyRing, signHttpRequest, verifyHttpRequest } from 'glint-protocol';

const { signingKey, verificationKey } = await generateHs256Key('wh-2026-01');
const ring = new KeyRing([verificationKey]);

const signed = await signHttpRequest({
  method: 'POST',
  url: 'https://consumer.example.com/webhooks/payments?v=1',
  type: 'payment.succeeded',
  iss: 'https://pay.example.com',
  data: { chargeId: 'ch_123', amount: 2500 },
  key: signingKey,
});

// Replaying signed.body to POST /webhooks/admin or PUT /webhooks/payments fails with HTTP_BINDING_MISMATCH.
const verified = await verifyHttpRequest({
  method: 'POST',
  url: '/webhooks/payments?v=1',
  body: signed.body,
  resolveKey: ring.asResolver(),
  algorithms: ['HS256'],
});
```

## CLI

```bash
# Generate an Ed25519 key pair (or --alg hs256)
npx glint keygen --alg ed25519 --kid key-2026-01

# Sign a payload using key material from env or --key-file (never raw secret flags)
GLINT_ED25519_PRIVATE_KEY="<base64url-pkcs8>" \
  npx glint sign --alg ed25519 --kid key-2026-01 --iss https://svc.example --type job.done --data '{"ok":true}' > env.json

# Inspect envelope metadata without verifying signature (always reports verified: false)
npx glint inspect env.json

# Verify an envelope or an NDJSON stream (--stream --require-closed)
GLINT_ED25519_PUBLIC_KEY="<base64url-spki>" \
  npx glint verify --alg ed25519 --kid key-2026-01 --iss https://svc.example env.json

# Run the official Glint v1 conformance vector suite
npx glint conformance
```

## Environment Variables

The library requires **no environment variables**. The CLI optionally reads key material from environment variables (see [.env.example](./.env.example)):

- `GLINT_HS256_SECRET` — Base64url 256-bit HMAC secret
- `GLINT_ED25519_PRIVATE_KEY` — Base64url PKCS8 Ed25519 private key
- `GLINT_ED25519_PUBLIC_KEY` — Base64url SPKI Ed25519 public key
- `GLINT_KEY_ID` — Default key identifier (`kid`)

## Development & Verification

```bash
npm install
npm run hooks:install   # enables .githooks/pre-commit
npm run check           # format, lint (with security rules), typecheck, tests+coverage, build, publint, secret scan, npm audit
```

## Release & Deployment

Publish to npm (runs `npm run check` automatically via `prepublishOnly`):

```bash
npm publish --access public --provenance
```

## Documentation & Governance

- [Protocol Specification (SPEC.md)](./SPEC.md)
- [Conformance Vectors (conformance/vectors.json)](./conformance/vectors.json)
- [Security Policy (SECURITY.md)](./SECURITY.md)
- [Contributing Guide (CONTRIBUTING.md)](./CONTRIBUTING.md)
- [Code of Conduct (CODE_OF_CONDUCT.md)](./CODE_OF_CONDUCT.md)
- [Changelog (CHANGELOG.md)](./CHANGELOG.md)

## License

[MIT](./LICENSE)
