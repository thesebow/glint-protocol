# PROJECT.md — glint-protocol

## Stack & Versions

- Runtime: Node.js >=22.0.0 (verified on Node v24.21.0 LTS, npm 11.6.2)
- Runtime dependencies: none (standard Web Crypto, TransformStream, TextEncoder)
- Language/Build: TypeScript 6.0.3, tsup 9.0.0 (dual ESM/CJS + `.d.ts`/`.d.cts` + ESM CLI)
- Quality/Security: ESLint 10.17.0, typescript-eslint 8.77.0, eslint-plugin-security 4.2.1, Prettier 3.10.3, Vitest 5.1.2 + coverage-v8, publint 0.3.25

## Commands

- Install: `npm install && npm run hooks:install`
- Build: `npm run build`
- Test: `npm test` / `npm run test:coverage`
- Full guardrail check: `npm run check`
- Regenerate conformance vectors: `npm run build && node scripts/generate-vectors.mjs`

## Structure

- `src/types.ts`, `src/errors.ts`, `src/encoding.ts`: protocol constants, error codes, base64url, constant-time compare
- `src/canonical.ts`: GCJ-1 canonical JSON serializer + strict RFC 8259 parser (depth/node/byte/dup-key/proto-key guards)
- `src/crypto.ts`, `src/keyring.ts`, `src/replay.ts`: Web Crypto HS256 & Ed25519, algorithm-pinned KeyRing, bounded MemoryReplayStore
- `src/envelope.ts`: create, parse, serialize, verify, inspect envelopes (`glint-v1\n` domain separation)
- `src/stream.ts`: `GlintStreamWriter`, `GlintStreamVerifier`, cursors, NDJSON & SSE `TransformStream` adapters
- `src/http.ts`: `signHttpRequest` / `verifyHttpRequest` binding method + target into `meta["glint.http"]`
- `src/conformance.ts`, `conformance/vectors.json`: cross-language conformance runner and test vectors
- `src/cli.ts`: zero-dependency `glint` CLI (only module using `node:*` imports)
- `scripts/check-secrets.mjs`: repository secret scanner run in `npm run check` and CI
- `test/`: unit, stream, HTTP, adversarial security, conformance, and CLI tests

## Environment Variables (CLI only; library needs none)

- `GLINT_HS256_SECRET`, `GLINT_ED25519_PRIVATE_KEY`, `GLINT_ED25519_PUBLIC_KEY`, `GLINT_KEY_ID`

## Key Decisions

- TypeScript pinned to `6.0.3` for full compatibility with `typescript-eslint@8.77.0` (`<6.1.0` peer range).
- Replay store records `(iss, id)` only after cryptographic verification succeeds to prevent unauthenticated cache pollution.
- CI actions pinned to full commit SHAs with least-privilege permissions.
- `conformance/vectors.json` uses clearly labeled deterministic test-only keys, never production secrets.

## Known Gotchas

- `src/index.ts` must remain free of `node:*` imports so browser/edge/Worker consumers stay supported.
- Run `npm run build` before `scripts/generate-vectors.mjs` because the generator imports from `dist/index.js`.
