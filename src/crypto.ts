import { GLINT_ERROR_CODES, GlintError } from './errors.js';
import { base64UrlDecode, base64UrlEncode, randomBytes } from './encoding.js';
import type { GlintAlgorithm, GlintSigningKey, GlintVerificationKey } from './types.js';

const MIN_HS256_KEY_BYTES = 32;
const KEY_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

function getSubtle(): SubtleCrypto {
  // globalThis.crypto.subtle is standard across Node 22+, browsers, Deno, Bun, and Workers.
  const subtle = globalThis.crypto.subtle as SubtleCrypto | undefined;
  if (subtle === undefined) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_KEY,
      'Web Crypto API (crypto.subtle) is unavailable in this runtime',
    );
  }
  return subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function assertValidKeyId(kid: string): void {
  if (!KEY_ID_PATTERN.test(kid)) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_KEY,
      'Key ID (kid) must be 1..128 ASCII chars matching [A-Za-z0-9._:-]',
    );
  }
}

function assertValidExpiry(expiresAt?: number): void {
  if (expiresAt !== undefined && (!Number.isSafeInteger(expiresAt) || expiresAt < 0)) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_KEY,
      'Key expiresAt must be a non-negative safe integer timestamp in ms',
    );
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await getSubtle().digest('SHA-256', toArrayBuffer(data));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(data: Uint8Array): Promise<string> {
  return base64UrlEncode(await sha256(data));
}

export async function importHs256Key(
  secret: Uint8Array | string,
  kid: string,
  options?: { readonly expiresAt?: number },
): Promise<{
  readonly signingKey: GlintSigningKey;
  readonly verificationKey: GlintVerificationKey;
}> {
  assertValidKeyId(kid);
  assertValidExpiry(options?.expiresAt);
  const raw = typeof secret === 'string' ? base64UrlDecode(secret) : secret;
  if (raw.byteLength < MIN_HS256_KEY_BYTES) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_KEY,
      `HS256 secret must be at least ${MIN_HS256_KEY_BYTES} bytes (256 bits)`,
    );
  }
  const key = await getSubtle().importKey(
    'raw',
    toArrayBuffer(raw),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
  const base =
    options?.expiresAt !== undefined
      ? { kid, alg: 'HS256' as const, key, expiresAt: options.expiresAt }
      : { kid, alg: 'HS256' as const, key };
  return {
    signingKey: base,
    verificationKey: base,
  };
}

export async function generateHs256Key(
  kid: string,
  options?: { readonly byteLength?: number; readonly expiresAt?: number },
): Promise<{
  readonly secret: string;
  readonly signingKey: GlintSigningKey;
  readonly verificationKey: GlintVerificationKey;
}> {
  const byteLength = options?.byteLength ?? 32;
  if (!Number.isInteger(byteLength) || byteLength < MIN_HS256_KEY_BYTES || byteLength > 1024) {
    throw new GlintError(
      GLINT_ERROR_CODES.INVALID_KEY,
      `HS256 byteLength must be an integer between ${MIN_HS256_KEY_BYTES} and 1024`,
    );
  }
  const raw = randomBytes(byteLength);
  const imported = await importHs256Key(
    raw,
    kid,
    options?.expiresAt !== undefined ? { expiresAt: options.expiresAt } : undefined,
  );
  return {
    secret: base64UrlEncode(raw),
    signingKey: imported.signingKey,
    verificationKey: imported.verificationKey,
  };
}

export async function generateEd25519KeyPair(
  kid: string,
  options?: { readonly expiresAt?: number },
): Promise<{
  readonly privateKeyPkcs8: string;
  readonly publicKeySpki: string;
  readonly signingKey: GlintSigningKey;
  readonly verificationKey: GlintVerificationKey;
}> {
  assertValidKeyId(kid);
  assertValidExpiry(options?.expiresAt);
  const pair = await getSubtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pkcs8 = new Uint8Array(await getSubtle().exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await getSubtle().exportKey('spki', pair.publicKey));

  // Re-import as non-extractable keys for runtime use.
  const signingKey = await importEd25519PrivateKey(pkcs8, kid, options);
  const verificationKey = await importEd25519PublicKey(spki, kid, options);

  return {
    privateKeyPkcs8: base64UrlEncode(pkcs8),
    publicKeySpki: base64UrlEncode(spki),
    signingKey,
    verificationKey,
  };
}

export async function importEd25519PrivateKey(
  pkcs8: Uint8Array | string,
  kid: string,
  options?: { readonly expiresAt?: number },
): Promise<GlintSigningKey> {
  assertValidKeyId(kid);
  assertValidExpiry(options?.expiresAt);
  const raw = typeof pkcs8 === 'string' ? base64UrlDecode(pkcs8) : pkcs8;
  try {
    const key = await getSubtle().importKey(
      'pkcs8',
      toArrayBuffer(raw),
      { name: 'Ed25519' },
      false,
      ['sign'],
    );
    return options?.expiresAt !== undefined
      ? { kid, alg: 'Ed25519', key, expiresAt: options.expiresAt }
      : { kid, alg: 'Ed25519', key };
  } catch {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_KEY, 'Invalid PKCS8 Ed25519 private key');
  }
}

export async function importEd25519PublicKey(
  spki: Uint8Array | string,
  kid: string,
  options?: { readonly expiresAt?: number },
): Promise<GlintVerificationKey> {
  assertValidKeyId(kid);
  assertValidExpiry(options?.expiresAt);
  const raw = typeof spki === 'string' ? base64UrlDecode(spki) : spki;
  try {
    const key = await getSubtle().importKey(
      'spki',
      toArrayBuffer(raw),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    return options?.expiresAt !== undefined
      ? { kid, alg: 'Ed25519', key, expiresAt: options.expiresAt }
      : { kid, alg: 'Ed25519', key };
  } catch {
    throw new GlintError(GLINT_ERROR_CODES.INVALID_KEY, 'Invalid SPKI Ed25519 public key');
  }
}

export async function signBytes(key: GlintSigningKey, payload: Uint8Array): Promise<Uint8Array> {
  const subtle = getSubtle();
  const buf = toArrayBuffer(payload);
  switch (key.alg) {
    case 'HS256': {
      const mac = await subtle.sign('HMAC', key.key, buf);
      return new Uint8Array(mac);
    }
    case 'Ed25519': {
      const sig = await subtle.sign('Ed25519', key.key, buf);
      return new Uint8Array(sig);
    }
  }
}

export async function verifyBytes(
  key: GlintVerificationKey,
  payload: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const expectedLength = expectedSignatureLength(key.alg);
  if (signature.byteLength !== expectedLength) {
    return false;
  }
  const subtle = getSubtle();
  const payloadBuf = toArrayBuffer(payload);
  const sigBuf = toArrayBuffer(signature);
  switch (key.alg) {
    case 'HS256':
      return subtle.verify('HMAC', key.key, sigBuf, payloadBuf);
    case 'Ed25519':
      return subtle.verify('Ed25519', key.key, sigBuf, payloadBuf);
  }
}

export function expectedSignatureLength(alg: GlintAlgorithm): number {
  switch (alg) {
    case 'HS256':
      return 32;
    case 'Ed25519':
      return 64;
  }
}
