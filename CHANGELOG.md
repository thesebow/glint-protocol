# Changelog

All notable changes to `glint-protocol` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added

- Glint Protocol v1 (`glint/1`) wire specification (`SPEC.md`).
- Deterministic Glint Canonical JSON (`GCJ-1`) serializer and strict RFC 8259 parser with byte, depth, node, duplicate-key, and prototype-pollution guards.
- Zero-dependency Web Crypto implementation for `HS256` and `Ed25519` signing, verification, and SHA-256 digests.
- Algorithm-pinned `KeyRing` with key rotation, revocation, and expiry enforcement.
- Bounded `MemoryReplayStore` and `ReplayStore` interface.
- Hash-chained streams (`GlintStreamWriter`, `GlintStreamVerifier`), resumable `GlintCursor` tokens, and Web `TransformStream` adapters for NDJSON and SSE.
- HTTP request binding (`signHttpRequest`, `verifyHttpRequest`) preventing cross-endpoint webhook replay.
- Official cross-language conformance runner (`glint-protocol/conformance`) and vectors (`conformance/vectors.json`).
- Zero-dependency `glint` CLI (`keygen`, `sign`, `verify`, `inspect`, `conformance`).
