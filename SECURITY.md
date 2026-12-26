# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:

- https://github.com/thesebow/glint-protocol/security/advisories/new

Include:

- Affected version and runtime (Node.js, Deno, Bun, Worker, browser)
- Clear description of the vulnerability and security impact
- Minimal reproduction steps or failing test case
- Any suggested mitigation if known

We aim to acknowledge reports within 48 hours and provide an initial assessment or remediation plan within 7 days.

## Security Design Guarantees

- Explicit verifier algorithm allowlists and per-`kid` algorithm pinning prevent algorithm-confusion attacks.
- Domain-separated signing input (`glint-v1\n`) prevents cross-protocol signature replay.
- Strict GCJ-1 parsing rejects duplicate keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), non-finite numbers, lone surrogates, and payloads exceeding byte/depth/node caps.
- Replay caches are only populated after cryptographic verification succeeds.
- Stream decoders bound line/event buffers to prevent memory exhaustion.
