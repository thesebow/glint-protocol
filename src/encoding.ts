import { GLINT_ERROR_CODES, GlintError } from './errors.js';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: true });

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

export function utf8Encode(input: string): Uint8Array {
  return TEXT_ENCODER.encode(input);
}

export function utf8Decode(bytes: Uint8Array): string {
  try {
    return TEXT_DECODER.decode(bytes);
  } catch {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_JSON, 'Input contains invalid UTF-8 bytes');
  }
}

export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    return '';
  }
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/u, '');
}

export function base64UrlDecode(encoded: string): Uint8Array {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (!BASE64URL_PATTERN.test(encoded) || encoded.length % 4 === 1) {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Invalid base64url encoding');
  }
  const padded =
    encoded.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (encoded.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new GlintError(GLINT_ERROR_CODES.MALFORMED_ENVELOPE, 'Invalid base64url encoding');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  // Reject non-canonical trailing bits so two distinct strings cannot decode to the same bytes.
  if (base64UrlEncode(bytes) !== encoded) {
    throw new GlintError(
      GLINT_ERROR_CODES.MALFORMED_ENVELOPE,
      'Non-canonical base64url encoding rejected',
    );
  }
  return bytes;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function constantTimeStringEqual(a: string, b: string): boolean {
  return constantTimeEqual(utf8Encode(a), utf8Encode(b));
}

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length <= 0 || length > 65_536) {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_KEY, 'Invalid random byte length');
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function generateGlintId(prefix = 'glt'): string {
  const timestamp = Date.now().toString(36).padStart(9, '0');
  const entropy = base64UrlEncode(randomBytes(12));
  return `${prefix}_${timestamp}_${entropy}`;
}
