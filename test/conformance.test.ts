import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runConformanceSuite, type ConformanceSuite } from '../src/conformance.js';

describe('official Glint v1 conformance suite', () => {
  it('passes 100% of canonicalization, envelope, stream, and HTTP vectors', async () => {
    const raw = await readFile(resolve(process.cwd(), 'conformance', 'vectors.json'), 'utf8');
    const suite = JSON.parse(raw) as ConformanceSuite;
    const report = await runConformanceSuite(suite);

    const failures = report.results.filter((r) => !r.passed);
    expect(failures).toEqual([]);
    expect(report.passed).toBe(true);
    expect(report.total).toBeGreaterThanOrEqual(20);
  });

  it('reports failures accurately when conformance expectations do not match', async () => {
    const raw = await readFile(resolve(process.cwd(), 'conformance', 'vectors.json'), 'utf8');
    const suite = JSON.parse(raw) as ConformanceSuite;
    const env0 = suite.envelopes[0];
    const env3 = suite.envelopes[3];
    const str0 = suite.streams[0];
    const str2 = suite.streams[2];
    const http0 = suite.http[0];
    const http1 = suite.http[1];
    if (!env0 || !env3 || !str0 || !str2 || !http0 || !http1) {
      throw new Error('Missing expected conformance vectors');
    }

    const mutated: ConformanceSuite = {
      ...suite,
      canonicalization: [
        { name: 'wrong canonical', input: '{"a":1}', expectedCanonical: '{"a":2}' },
        { name: 'expected error not thrown', input: '{"a":1}', expectedError: 'FORBIDDEN_KEY' },
        { name: 'unexpected error', input: '{bad' },
      ],
      envelopes: [
        {
          ...env0,
          name: 'digest mismatch',
          expectedDigest: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        },
        {
          ...env0,
          name: 'expected error missed',
          expectedError: 'EXPIRED',
        },
        {
          name: 'unexpected failure',
          envelope: env3.envelope,
          algorithms: env3.algorithms,
          nowMs: env3.nowMs,
        },
      ],
      streams: [
        {
          ...str0,
          name: 'stream digest mismatch',
          expectedFinalDigest: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        },
        {
          ...str0,
          name: 'stream expected error missed',
          expectedError: 'STREAM_TRUNCATED',
        },
        {
          name: 'stream unexpected error',
          frames: str2.frames,
          algorithms: str2.algorithms,
          nowMs: str2.nowMs,
        },
      ],
      http: [
        {
          ...http0,
          name: 'http digest mismatch',
          expectedDigest: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        },
        {
          ...http0,
          name: 'http expected error missed',
          expectedError: 'HTTP_BINDING_MISMATCH',
        },
        {
          name: 'http unexpected error',
          method: http1.method,
          url: http1.url,
          body: http1.body,
          algorithms: http1.algorithms,
          nowMs: http1.nowMs,
        },
      ],
    };

    const report = await runConformanceSuite(mutated);
    expect(report.passed).toBe(false);
    expect(report.failedCount).toBe(12);
  });
});
