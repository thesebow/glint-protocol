import { describe, expect, it } from 'vitest';
import { canonicalize, GLINT_ERROR_CODES, GlintError, parseStrictJson } from '../src/index.js';

describe('GCJ-1 canonicalization and strict JSON parsing', () => {
  it('sorts object keys deterministically and strips whitespace', () => {
    const parsed = parseStrictJson(
      '{\n  "z": 1,\n  "a": { "b": true, "A": -0 },\n  "m": [1, "x", null]\n}',
    );
    expect(canonicalize(parsed)).toBe('{"a":{"A":0,"b":true},"m":[1,"x",null],"z":1}');
  });

  it('normalizes -0 to 0 on both parse and serialize', () => {
    expect(canonicalize({ zero: -0 })).toBe('{"zero":0}');
    expect(parseStrictJson('-0')).toBe(0);
  });

  it('handles unicode, surrogate pairs, and control escapes accurately', () => {
    const input = { emoji: '🚀', text: 'line1\nline2\t"quoted"\\\u0007' };
    const canonical = canonicalize(input);
    expect(canonical).toBe('{"emoji":"🚀","text":"line1\\nline2\\t\\"quoted\\"\\\\\\u0007"}');
    expect(parseStrictJson(canonical)).toEqual(input);
  });

  it('omits undefined properties on objects but rejects undefined array elements', () => {
    expect(canonicalize({ a: 1, b: undefined })).toBe('{"a":1}');
    expect(() => canonicalize([1, undefined])).toThrow(GlintError);
  });

  it('rejects NaN, Infinity, and non-plain objects', () => {
    expect(() => canonicalize({ n: Number.NaN })).toThrow(GlintError);
    expect(() => canonicalize({ n: Number.POSITIVE_INFINITY })).toThrow(GlintError);
    expect(() => canonicalize(new Date())).toThrow(GlintError);
  });

  it('rejects lone UTF-16 surrogates', () => {
    expect(() => canonicalize('\ud800')).toThrow(GlintError);
    expect(() => canonicalize('\udc00')).toThrow(GlintError);
    expect(() => parseStrictJson('"\\ud800"')).toThrow(GlintError);
  });

  it('rejects forbidden prototype-pollution keys during parse and serialize', () => {
    for (const bad of ['__proto__', 'constructor', 'prototype']) {
      try {
        parseStrictJson(`{"${bad}":{"pwn":true}}`);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(GlintError);
        expect((err as GlintError).code).toBe(GLINT_ERROR_CODES.FORBIDDEN_KEY);
      }

      const obj = Object.create(null) as Record<string, unknown>;
      obj[bad] = 1;
      try {
        canonicalize(obj);
        expect.unreachable();
      } catch (err) {
        expect(err).toBeInstanceOf(GlintError);
        expect((err as GlintError).code).toBe(GLINT_ERROR_CODES.FORBIDDEN_KEY);
      }
    }
  });

  it('rejects duplicate object keys to prevent parser-differential smuggling', () => {
    expect(() => parseStrictJson('{"a":1,"a":2}')).toThrow(GlintError);
  });

  it('enforces maxBytes, maxDepth, and maxNodes limits', () => {
    try {
      parseStrictJson('{"a":"0123456789"}', { maxBytes: 8 });
      expect.unreachable();
    } catch (err) {
      expect((err as GlintError).code).toBe(GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE);
    }

    try {
      parseStrictJson('[[[[[1]]]]]', { maxDepth: 3 });
      expect.unreachable();
    } catch (err) {
      expect((err as GlintError).code).toBe(GLINT_ERROR_CODES.DEPTH_LIMIT_EXCEEDED);
    }

    try {
      parseStrictJson('[1,2,3,4,5]', { maxNodes: 4 });
      expect.unreachable();
    } catch (err) {
      expect((err as GlintError).code).toBe(GLINT_ERROR_CODES.NODE_LIMIT_EXCEEDED);
    }
  });

  it('rejects malformed UTF-8 bytes and trailing tokens', () => {
    expect(() => parseStrictJson(new Uint8Array([0xff, 0xfe]))).toThrow(GlintError);
    expect(() => parseStrictJson('{"a":1} trailing')).toThrow(GlintError);
  });

  it('parses scientific notation, escapes, empty structures, and rejects invalid JSON syntax', () => {
    expect(
      parseStrictJson(
        '{"emptyObj":{},"emptyArr":[],"n":-1.25e+2,"b":false,"s":"\\b\\f\\r\\/\\u0041"}',
      ),
    ).toEqual({
      emptyObj: {},
      emptyArr: [],
      n: -125,
      b: false,
      s: '\b\f\r/A',
    });
    expect(canonicalize({ s: '\b\f\r\n\t\\"x' })).toBe('{"s":"\\b\\f\\r\\n\\t\\\\\\"x"}');
    expect(canonicalize(null)).toBe('null');
    expect(canonicalize(false)).toBe('false');
    expect(parseStrictJson(new Uint8Array(Buffer.from('{"ok":true}', 'utf8')))).toEqual({
      ok: true,
    });

    const malformedCases = [
      '',
      '{',
      '{"a":1',
      '{"a" 1}',
      '{1:2}',
      '{"a":1 2}',
      '[1 2]',
      '[1',
      '"unterminated',
      '"bad\\xescape"',
      '"bad\\u123"',
      '"bad\\uZZZZ"',
      '"raw\nnewline"',
      'tru',
      'fals',
      'nul',
      '-',
      '1.',
      '1e',
      '1e+999',
      '@',
      '{"a":1,}',
    ];
    for (const raw of malformedCases) {
      expect(() => parseStrictJson(raw)).toThrow(GlintError);
    }

    expect(() => parseStrictJson('{"a":1}', { maxBytes: 0 })).toThrow(GlintError);
    expect(() => parseStrictJson('{"a":1}', { maxDepth: 0 })).toThrow(GlintError);
    expect(() => parseStrictJson('{"a":1}', { maxNodes: 0 })).toThrow(GlintError);
    expect(() => parseStrictJson(new Uint8Array(20), { maxBytes: 10 })).toThrow(GlintError);
    expect(() => canonicalize('0123456789abcdef', { maxBytes: 8 })).toThrow(GlintError);
    expect(() => canonicalize([[[[1]]]], { maxDepth: 2 })).toThrow(GlintError);
    expect(() => canonicalize([1, 2, 3, 4], { maxNodes: 3 })).toThrow(GlintError);
    expect(() => canonicalize(Symbol('x'))).toThrow(GlintError);
  });
});
