import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import { utf8Decode, utf8Encode } from './encoding.js';
import {
  DEFAULT_PARSE_LIMITS,
  type JsonArray,
  type JsonObject,
  type JsonValue,
  type ParseLimits,
} from './types.js';

const FORBIDDEN_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

function resolveLimits(limits?: ParseLimits): Required<ParseLimits> {
  const maxBytes = limits?.maxBytes ?? DEFAULT_PARSE_LIMITS.maxBytes;
  const maxDepth = limits?.maxDepth ?? DEFAULT_PARSE_LIMITS.maxDepth;
  const maxNodes = limits?.maxNodes ?? DEFAULT_PARSE_LIMITS.maxNodes;
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'maxBytes must be a positive integer');
  }
  if (!Number.isInteger(maxDepth) || maxDepth <= 0) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'maxDepth must be a positive integer');
  }
  if (!Number.isInteger(maxNodes) || maxNodes <= 0) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'maxNodes must be a positive integer');
  }
  return { maxBytes, maxDepth, maxNodes };
}

function assertValidString(value: string): void {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          'Strings must not contain unpaired UTF-16 high surrogates',
        );
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_JSON,
        'Strings must not contain unpaired UTF-16 low surrogates',
      );
    }
  }
}

function escapeCanonicalString(value: string): string {
  assertValidString(value);
  let out = '"';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x08) {
      out += '\\b';
    } else if (code === 0x0c) {
      out += '\\f';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += value.charAt(i);
    }
  }
  out += '"';
  return out;
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function canonicalize(value: unknown, limits?: ParseLimits): string {
  const resolved = resolveLimits(limits);
  let nodeCount = 0;

  function serialize(current: unknown, depth: number): string {
    nodeCount += 1;
    if (nodeCount > resolved.maxNodes) {
      throw new GlintError(
        GLINT_ERROR_CODES.NODE_LIMIT_EXCEEDED,
        'JSON node count limit exceeded',
        {
          maxNodes: resolved.maxNodes,
        },
      );
    }
    if (depth > resolved.maxDepth) {
      throw new GlintError(GLINT_ERROR_CODES.DEPTH_LIMIT_EXCEEDED, 'JSON nesting depth exceeded', {
        maxDepth: resolved.maxDepth,
      });
    }

    if (current === null) {
      return 'null';
    }
    if (typeof current === 'boolean') {
      return current ? 'true' : 'false';
    }
    if (typeof current === 'number') {
      if (!Number.isFinite(current)) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          'Non-finite numbers (NaN, Infinity) are not allowed in GCJ-1',
        );
      }
      return Object.is(current, -0) ? '0' : String(current);
    }
    if (typeof current === 'string') {
      return escapeCanonicalString(current);
    }
    if (Array.isArray(current)) {
      const items: string[] = [];
      for (const entry of current) {
        if (entry === undefined) {
          throw new GlintError(
            GLINT_ERROR_CODES.MALFORMED_JSON,
            'Array elements must not be undefined in GCJ-1',
          );
        }
        items.push(serialize(entry, depth + 1));
      }
      return `[${items.join(',')}]`;
    }
    if (typeof current === 'object') {
      if (!isPlainObject(current)) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          'Only plain objects are allowed in GCJ-1',
        );
      }
      const keys = Object.keys(current).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const pairs: string[] = [];
      for (const key of keys) {
        if (FORBIDDEN_KEYS.has(key)) {
          throw new GlintError(
            GLINT_ERROR_CODES.FORBIDDEN_KEY,
            `Forbidden object key "${key}" is rejected`,
          );
        }
        const entry = current[key];
        if (entry === undefined) {
          continue;
        }
        pairs.push(`${escapeCanonicalString(key)}:${serialize(entry, depth + 1)}`);
      }
      return `{${pairs.join(',')}}`;
    }

    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_JSON,
      `Unsupported value type "${typeof current}" in GCJ-1`,
    );
  }

  const output = serialize(value, 0);
  const byteLength = utf8Encode(output).byteLength;
  if (byteLength > resolved.maxBytes) {
    throw new GlintError(GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE, 'Serialized payload exceeds limit', {
      maxBytes: resolved.maxBytes,
      actualBytes: byteLength,
    });
  }
  return output;
}

class StrictJsonParser {
  private readonly input: string;
  private readonly limits: Required<ParseLimits>;
  private pos = 0;
  private nodes = 0;

  public constructor(input: string, limits: Required<ParseLimits>) {
    this.input = input;
    this.limits = limits;
  }

  public parse(): JsonValue {
    this.skipWhitespace();
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.pos !== this.input.length) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_JSON,
        `Unexpected trailing token at position ${this.pos}`,
      );
    }
    return value;
  }

  private bumpNodes(): void {
    this.nodes += 1;
    if (this.nodes > this.limits.maxNodes) {
      throw new GlintError(
        GLINT_ERROR_CODES.NODE_LIMIT_EXCEEDED,
        'JSON node count limit exceeded',
        { maxNodes: this.limits.maxNodes },
      );
    }
  }

  private skipWhitespace(): void {
    while (this.pos < this.input.length) {
      const ch = this.input.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): JsonValue {
    this.bumpNodes();
    if (depth > this.limits.maxDepth) {
      throw new GlintError(GLINT_ERROR_CODES.DEPTH_LIMIT_EXCEEDED, 'JSON nesting depth exceeded', {
        maxDepth: this.limits.maxDepth,
      });
    }
    if (this.pos >= this.input.length) {
      throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Unexpected end of JSON input');
    }

    const ch = this.input.charCodeAt(this.pos);
    if (ch === 0x7b) {
      return this.parseObject(depth);
    }
    if (ch === 0x5b) {
      return this.parseArray(depth);
    }
    if (ch === 0x22) {
      return this.parseString();
    }
    if (ch === 0x74) {
      return this.parseLiteral('true', true);
    }
    if (ch === 0x66) {
      return this.parseLiteral('false', false);
    }
    if (ch === 0x6e) {
      return this.parseLiteral('null', null);
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return this.parseNumber();
    }

    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_JSON,
      `Unexpected character at position ${this.pos}`,
    );
  }

  private parseLiteral<T extends boolean | null>(literal: string, value: T): T {
    if (!this.input.startsWith(literal, this.pos)) {
      throw new GlintError(
        GLINT_ERROR_CODES.MALFORMED_JSON,
        `Invalid token at position ${this.pos}`,
      );
    }
    this.pos += literal.length;
    return value;
  }

  private parseObject(depth: number): JsonObject {
    this.pos += 1; // '{'
    this.skipWhitespace();
    const obj: JsonObject = {};
    const seenKeys = new Set<string>();

    if (this.pos < this.input.length && this.input.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1;
      return obj;
    }

    for (;;) {
      this.skipWhitespace();
      if (this.pos >= this.input.length || this.input.charCodeAt(this.pos) !== 0x22) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Expected string key at position ${this.pos}`,
        );
      }
      const key = this.parseString();
      if (FORBIDDEN_KEYS.has(key)) {
        throw new GlintError(
          GLINT_ERROR_CODES.FORBIDDEN_KEY,
          `Forbidden object key "${key}" is rejected`,
        );
      }
      if (seenKeys.has(key)) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Duplicate object key "${key}" is rejected`,
        );
      }
      seenKeys.add(key);

      this.skipWhitespace();
      if (this.pos >= this.input.length || this.input.charCodeAt(this.pos) !== 0x3a) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Expected ':' after key at position ${this.pos}`,
        );
      }
      this.pos += 1;
      this.skipWhitespace();
      const val = this.parseValue(depth + 1);
      Object.defineProperty(obj, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      this.skipWhitespace();
      if (this.pos >= this.input.length) {
        throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Unterminated JSON object');
      }
      const next = this.input.charCodeAt(this.pos);
      if (next === 0x7d) {
        this.pos += 1;
        return obj;
      }
      if (next !== 0x2c) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Expected ',' or '}' at position ${this.pos}`,
        );
      }
      this.pos += 1;
    }
  }

  private parseArray(depth: number): JsonArray {
    this.pos += 1; // '['
    this.skipWhitespace();
    const arr: JsonArray = [];

    if (this.pos < this.input.length && this.input.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1;
      return arr;
    }

    for (;;) {
      this.skipWhitespace();
      arr.push(this.parseValue(depth + 1));
      this.skipWhitespace();
      if (this.pos >= this.input.length) {
        throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Unterminated JSON array');
      }
      const next = this.input.charCodeAt(this.pos);
      if (next === 0x5d) {
        this.pos += 1;
        return arr;
      }
      if (next !== 0x2c) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Expected ',' or ']' at position ${this.pos}`,
        );
      }
      this.pos += 1;
    }
  }

  private parseString(): string {
    this.pos += 1; // '"'
    let out = '';
    while (this.pos < this.input.length) {
      const ch = this.input.charCodeAt(this.pos);
      if (ch === 0x22) {
        this.pos += 1;
        assertValidString(out);
        return out;
      }
      if (ch < 0x20) {
        throw new GlintError(
          GLINT_ERROR_CODES.MALFORMED_JSON,
          `Unescaped control character in string at position ${this.pos}`,
        );
      }
      if (ch === 0x5c) {
        this.pos += 1;
        if (this.pos >= this.input.length) {
          throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Unterminated escape sequence');
        }
        const esc = this.input.charCodeAt(this.pos);
        this.pos += 1;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += '\\';
            break;
          case 0x2f:
            out += '/';
            break;
          case 0x62:
            out += '\b';
            break;
          case 0x66:
            out += '\f';
            break;
          case 0x6e:
            out += '\n';
            break;
          case 0x72:
            out += '\r';
            break;
          case 0x74:
            out += '\t';
            break;
          case 0x75: {
            if (this.pos + 4 > this.input.length) {
              throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Incomplete unicode escape');
            }
            const hex = this.input.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Invalid unicode escape');
            }
            this.pos += 4;
            out += String.fromCharCode(Number.parseInt(hex, 16));
            break;
          }
          default:
            throw new GlintError(
              GLINT_ERROR_CODES.MALFORMED_JSON,
              `Invalid escape character at position ${this.pos - 1}`,
            );
        }
      } else {
        out += this.input.charAt(this.pos);
        this.pos += 1;
      }
    }
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Unterminated JSON string');
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.input.charCodeAt(this.pos) === 0x2d) {
      this.pos += 1;
    }
    if (this.pos >= this.input.length) {
      throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Invalid number');
    }
    const firstDigit = this.input.charCodeAt(this.pos);
    if (firstDigit === 0x30) {
      this.pos += 1;
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      this.pos += 1;
      while (
        this.pos < this.input.length &&
        this.input.charCodeAt(this.pos) >= 0x30 &&
        this.input.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
    } else {
      throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Invalid number');
    }

    if (this.pos < this.input.length && this.input.charCodeAt(this.pos) === 0x2e) {
      this.pos += 1;
      const fracStart = this.pos;
      while (
        this.pos < this.input.length &&
        this.input.charCodeAt(this.pos) >= 0x30 &&
        this.input.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
      if (this.pos === fracStart) {
        throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Invalid fractional number');
      }
    }

    if (
      this.pos < this.input.length &&
      (this.input.charCodeAt(this.pos) === 0x65 || this.input.charCodeAt(this.pos) === 0x45)
    ) {
      this.pos += 1;
      if (
        this.pos < this.input.length &&
        (this.input.charCodeAt(this.pos) === 0x2b || this.input.charCodeAt(this.pos) === 0x2d)
      ) {
        this.pos += 1;
      }
      const expStart = this.pos;
      while (
        this.pos < this.input.length &&
        this.input.charCodeAt(this.pos) >= 0x30 &&
        this.input.charCodeAt(this.pos) <= 0x39
      ) {
        this.pos += 1;
      }
      if (this.pos === expStart) {
        throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Invalid exponent in number');
      }
    }

    const raw = this.input.slice(start, this.pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Number overflows finite IEEE-754');
    }
    return Object.is(num, -0) ? 0 : num;
  }
}

export function parseStrictJson(input: string | Uint8Array, limits?: ParseLimits): JsonValue {
  const resolved = resolveLimits(limits);
  let text: string;
  if (typeof input === 'string') {
    const byteLength = utf8Encode(input).byteLength;
    if (byteLength > resolved.maxBytes) {
      throw new GlintError(GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE, 'JSON input exceeds byte limit', {
        maxBytes: resolved.maxBytes,
        actualBytes: byteLength,
      });
    }
    text = input;
  } else {
    if (input.byteLength > resolved.maxBytes) {
      throw new GlintError(GLINT_ERROR_CODES.PAYLOAD_TOO_LARGE, 'JSON input exceeds byte limit', {
        maxBytes: resolved.maxBytes,
        actualBytes: input.byteLength,
      });
    }
    text = utf8Decode(input);
  }
  return new StrictJsonParser(text, resolved).parse();
}
