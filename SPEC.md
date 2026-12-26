# Glint Protocol Specification (v1)

- **Protocol identifier**: `glint/1`
- **Status**: Stable Draft (`1.0.0`)
- **Media types**: `application/glint+json` (single envelope), `application/x-ndjson` (envelope stream), `text/event-stream` (SSE framing)

## 1. Overview

Glint is a wire-level protocol for cryptographically authenticated JSON envelopes and tamper-evident, resumable hash-chained event streams. It is designed to operate across untrusted proxies, JSON re-serializers, HTTP webhooks, Server-Sent Events (SSE), NDJSON pipelines, and heterogeneous runtimes without external runtime dependencies.

Design goals:

1. **Deterministic verification across JSON re-serialization** via Glint Canonical JSON (`GCJ-1`).
2. **Elimination of algorithm confusion** via explicit verifier allowlists and per-key algorithm pinning.
3. **Domain separation** preventing cross-protocol signature replay.
4. **Tamper-evident streaming** detecting dropped, reordered, duplicated, modified, spliced, or truncated frames.
5. **Bounded resource consumption** against JSON bombs, deep nesting, duplicate-key smuggling, prototype pollution, and unbounded stream buffering.

## 2. Primitives and Encoding

- **Character encoding**: Strict UTF-8 (invalid byte sequences MUST be rejected).
- **Binary-to-text encoding**: Unpadded Base64url (RFC 4648 §5, alphabet `A-Z`, `a-z`, `0-9`, `-`, `_`). Decoders MUST reject non-canonical trailing bits and padding characters (`=`).
- **Hash function**: SHA-256 (32 raw bytes, 43 Base64url characters).
- **Signature / MAC algorithms**:
  - `HS256`: HMAC-SHA-256 with a secret key of at least 32 bytes (256 bits). Produces a 32-byte MAC (43 Base64url chars).
  - `Ed25519`: EdDSA over Curve25519 (RFC 8032). Produces a 64-byte signature (86 Base64url chars).

## 3. Glint Canonical JSON (GCJ-1)

GCJ-1 is a strict deterministic profile compatible with RFC 8785 (JCS):

1. **Whitespace**: No insignificant whitespace outside string literals.
2. **Objects**: Member keys MUST be sorted in ascending order by UTF-16 code units (equivalent to standard lexicographical UTF-16 comparison).
3. **Forbidden keys**: Any object containing keys `__proto__`, `constructor`, or `prototype` at any depth MUST be rejected (`FORBIDDEN_KEY`).
4. **Duplicate keys**: Decoders MUST reject any JSON object containing duplicate keys (`MALFORMED_JSON`).
5. **Numbers**: Must be finite IEEE-754 numbers. `-0` MUST serialize as `0`. Serialization follows ES2015+ `Number.prototype.toString()`.
6. **Strings**: Must not contain lone UTF-16 surrogates. Control characters `U+0000`–`U+001F` MUST be escaped (`\b`, `\f`, `\n`, `\r`, `\t`, or lowercase `\u00xx`); `"` and `\` MUST be escaped.
7. **Resource bounds**: Implementations MUST enforce defaults (configurable):
   - Maximum serialized byte length: `1,048,576` bytes (1 MiB)
   - Maximum nesting depth: `32`
   - Maximum total JSON nodes: `10,000`

## 4. Envelope Format

A Glint v1 envelope is a JSON object containing ONLY fields from the following allowlist. Any unknown top-level field MUST be rejected (`MALFORMED_ENVELOPE`).

| Field  | Type       | Required    | Constraints                                                                                                        |
| ------ | ---------- | ----------- | ------------------------------------------------------------------------------------------------------------------ |
| `v`    | integer    | Yes         | MUST equal `1`                                                                                                     |
| `id`   | string     | Yes         | Unique per `iss`; regex `^[A-Za-z0-9._:-]{1,128}$`                                                                 |
| `type` | string     | Yes         | Event type; regex `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`                                                           |
| `iss`  | string     | Yes         | Non-empty printable string, 1..256 chars, no control chars                                                         |
| `sub`  | string     | No          | Optional subject/topic, 1..256 printable chars                                                                     |
| `ts`   | integer    | Yes         | Issued-at Unix timestamp in milliseconds (safe integer >= 0)                                                       |
| `exp`  | integer    | No          | Expiration Unix timestamp in ms (safe integer >= `ts`)                                                             |
| `alg`  | string     | Yes         | `"HS256"` or `"Ed25519"`                                                                                           |
| `kid`  | string     | Yes         | Key identifier; regex `^[A-Za-z0-9._:-]{1,128}$`                                                                   |
| `sid`  | string     | Conditional | Stream ID; regex `^[A-Za-z0-9._:-]{1,128}$`; required iff `seq` present                                            |
| `seq`  | integer    | Conditional | Contiguous stream frame index (`0, 1, 2, ...`); required iff `sid` present                                         |
| `prev` | string     | Conditional | 43-char Base64url SHA-256 digest of previous frame; forbidden if `seq == 0` or `sid` absent; REQUIRED if `seq > 0` |
| `meta` | object     | No          | Flat map of up to 32 printable string values (key `^[A-Za-z0-9._:-]{1,64}$`, value <= 512 chars)                   |
| `data` | JSON value | Yes         | Arbitrary valid GCJ-1 JSON value                                                                                   |
| `sig`  | string     | Yes         | Unpadded Base64url signature/MAC matching `alg` length                                                             |

## 5. Signing Input, Digest, and Verification

### 5.1 Signing Input

Given an envelope `E`, construct `U` by removing the `sig` field while preserving all other present fields.

```
C = UTF8(GCJ1(U))
M = UTF8("glint-v1\n") || C
```

### 5.2 Frame Digest

```
digest(E) = Base64url(SHA256(M))
```

### 5.3 Signature Computation

- If `alg == "HS256"`: `sig = Base64url(HMAC-SHA256(secret, M))`
- If `alg == "Ed25519"`: `sig = Base64url(Ed25519.Sign(privateKey, M))`

### 5.4 Verification Procedure

A verifier MUST perform these steps in order:

1. Enforce configured algorithm allowlist (`algorithms` MUST be non-empty).
2. Parse input using strict GCJ-1 parser with byte, depth, node, duplicate-key, and forbidden-key limits.
3. Validate envelope schema and exact `sig` decoded byte length (`32` for `HS256`, `64` for `Ed25519`).
4. Verify `envelope.alg` is in the caller's allowed `algorithms` list (`ALG_MISMATCH`).
5. Verify optional `expectedIss` (`ISSUER_MISMATCH`) and `expectedType` (`TYPE_MISMATCH`).
6. Validate freshness using current time `nowMs` and `clockSkewMs` (default 30,000 ms):
   - Reject if `ts > nowMs + clockSkewMs` (`CLOCK_SKEW`).
   - Reject if `exp` is present and `nowMs > exp + clockSkewMs` (`EXPIRED`).
   - Reject if `maxAgeMs != null` and `nowMs - ts > maxAgeMs + clockSkewMs` (`EXPIRED`).
7. Resolve verification key by `(kid, alg)`. Verify the resolved key exists (`KEY_NOT_FOUND`), its pinned algorithm equals `envelope.alg` (`ALG_MISMATCH`), and it is not expired (`KEY_EXPIRED`).
8. Compute signing input `M` and verify `sig` in constant time (`INVALID_SIGNATURE`).
9. **After** signature verification succeeds, if a replay store is configured, atomically check and record replay key `iss + "\u0000" + id` (`REPLAY_DETECTED`).

## 6. Hash-Chained Streams and Resumable Cursors

A Glint stream is an ordered sequence of envelopes sharing `sid`:

- Frame 0 (genesis): `seq = 0`, `prev` omitted.
- Frame `k > 0`: `seq = k`, `prev = digest(frame k - 1)`.
- Terminal frame: `type = "glint.stream.end"`, `data = { "count": <number of non-terminal frames>, ... }`.

Verifiers MUST enforce:

- Every frame carries `sid` and `seq`.
- `sid` matches the stream's established or expected `sid` (`STREAM_ID_MISMATCH`).
- `seq` equals `lastSeq + 1` (or `0` for genesis) (`SEQUENCE_GAP`).
- For `seq > 0`, `prev` equals `lastDigest` in constant time (`CHAIN_BROKEN`).
- No frames may follow `glint.stream.end` (`STREAM_ALREADY_CLOSED`).
- When verifying from genesis, `data.count` on `glint.stream.end` MUST equal the count of non-terminal frames observed (`CHAIN_BROKEN`).
- When `requireClosed` is enforced, reaching EOF without `glint.stream.end` MUST fail with `STREAM_TRUNCATED`.

### Resumable Cursor

A stream checkpoint is represented by a `GlintCursor`:

```json
{
  "v": 1,
  "sid": "str_example",
  "lastSeq": 42,
  "lastDigest": "<43-char base64url SHA-256 digest>",
  "closed": false
}
```

Serialized as `Base64url(UTF8(GCJ1(cursor)))`. Resuming a verifier from a trusted cursor anchors `sid`, `lastSeq`, and `lastDigest` without re-verifying prior frames.

## 7. Transport Bindings

### 7.1 NDJSON Streaming

Each frame is encoded as `GCJ1(envelope) + "\n"`. Stream decoders MUST bound line buffers (default `1,048,576` bytes) to prevent unbounded memory growth.

### 7.2 Server-Sent Events (SSE)

Each frame is encoded as:

```
id: <envelope.id>
event: <envelope.type>
data: <GCJ1(envelope)>

```

Control characters (`\r`, `\n`) in SSE header fields MUST be rejected.

### 7.3 HTTP Request Binding

To prevent cross-endpoint webhook replay, `meta["glint.http"]` binds the canonical HTTP method and request target:

```
<UPPERCASE_METHOD> <pathname><search>
```

Example: `POST /webhooks/billing?v=2`. Verifiers normalize the incoming HTTP method and URL target and compare against `meta["glint.http"]` in constant time (`HTTP_BINDING_MISMATCH`).

## 8. Error Codes

Standardized machine-readable codes:
`MALFORMED_JSON`, `MALFORMED_ENVELOPE`, `FORBIDDEN_KEY`, `DEPTH_LIMIT_EXCEEDED`, `NODE_LIMIT_EXCEEDED`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_ALGORITHM`, `ALG_MISMATCH`, `KEY_NOT_FOUND`, `KEY_EXPIRED`, `INVALID_KEY`, `INVALID_SIGNATURE`, `EXPIRED`, `CLOCK_SKEW`, `REPLAY_DETECTED`, `ISSUER_MISMATCH`, `TYPE_MISMATCH`, `STREAM_ID_MISMATCH`, `SEQUENCE_GAP`, `CHAIN_BROKEN`, `STREAM_ALREADY_CLOSED`, `STREAM_TRUNCATED`, `INVALID_CURSOR`, `HTTP_BINDING_MISMATCH`.
