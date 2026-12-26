import { describe, expect, it } from 'vitest';
import {
  base64UrlDecode,
  base64UrlEncode,
  constantTimeEqual,
  generateEd25519KeyPair,
  generateHs256Key,
  GLINT_ERROR_CODES,
  GlintError,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  importHs256Key,
  KeyRing,
  signBytes,
  utf8Encode,
  verifyBytes,
} from '../src/index.js';

describe('crypto primitives and KeyRing', () => {
  it('generates, signs, and verifies HS256 and Ed25519 keys', async () => {
    const payload = utf8Encode('glint-v1\n{"hello":"world"}');

    const hs = await generateHs256Key('hs-1');
    const hsSig = await signBytes(hs.signingKey, payload);
    expect(hsSig.byteLength).toBe(32);
    expect(await verifyBytes(hs.verificationKey, payload, hsSig)).toBe(true);
    expect(await verifyBytes(hs.verificationKey, utf8Encode('tampered'), hsSig)).toBe(false);

    const ed = await generateEd25519KeyPair('ed-1');
    const edSig = await signBytes(ed.signingKey, payload);
    expect(edSig.byteLength).toBe(64);
    expect(await verifyBytes(ed.verificationKey, payload, edSig)).toBe(true);
    expect(await verifyBytes(ed.verificationKey, utf8Encode('tampered'), edSig)).toBe(false);

    // Roundtrip export/import.
    const reimportedPriv = await importEd25519PrivateKey(ed.privateKeyPkcs8, 'ed-1');
    const reimportedPub = await importEd25519PublicKey(ed.publicKeySpki, 'ed-1');
    const edSig2 = await signBytes(reimportedPriv, payload);
    expect(await verifyBytes(reimportedPub, payload, edSig2)).toBe(true);
  });

  it('rejects weak HS256 secrets under 256 bits and invalid key formats', async () => {
    await expect(importHs256Key(new Uint8Array(16), 'short')).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });
    await expect(importEd25519PublicKey('AAAA', 'bad-ed')).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });
    await expect(importEd25519PrivateKey('AAAA', 'bad-ed')).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });
  });

  it('rejects non-canonical base64url encodings', () => {
    const raw = new Uint8Array([0xff]);
    const valid = base64UrlEncode(raw);
    expect(valid).toBe('_w');
    expect(base64UrlDecode(valid)).toEqual(raw);
    // Trailing non-zero unused bit in '_x' decodes to [0xff] too unless canonicality is checked.
    expect(() => base64UrlDecode('_x')).toThrow(GlintError);
    expect(() => base64UrlDecode('_w==')).toThrow(GlintError);
  });

  it('compares bytes in constant time', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });

  it('supports KeyRing rotation, revocation, and pins algorithms per kid', async () => {
    const hs = await generateHs256Key('k1');
    const ed = await generateEd25519KeyPair('k2');
    const ring = new KeyRing([hs.verificationKey, ed.verificationKey]);
    expect(ring.listKeyIds()).toEqual(['k1', 'k2']);

    const resolver = ring.asResolver();
    expect(resolver('k1', 'HS256')).toBe(hs.verificationKey);
    expect(() => resolver('k1', 'Ed25519')).toThrow(GlintError);

    expect(ring.revoke('k1')).toBe(true);
    expect(resolver('k1', 'HS256')).toBeUndefined();

    const hs2 = await generateHs256Key('k2');
    ring.rotate(hs2.verificationKey);
    expect(resolver('k2', 'HS256')).toBe(hs2.verificationKey);
    expect(ring.get('k2')).toBe(hs2.verificationKey);
    expect(() => ring.add(hs2.verificationKey)).toThrow(GlintError);
  });

  it('validates key IDs, expiry, byte lengths, encoding edge cases, and GlintError.toJSON', async () => {
    expect(base64UrlEncode(new Uint8Array(0))).toBe('');
    expect(base64UrlDecode('')).toEqual(new Uint8Array(0));
    expect(() => base64UrlDecode('!')).toThrow(GlintError);

    await expect(generateHs256Key('bad kid!')).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });
    await expect(generateHs256Key('ok', { expiresAt: -1 })).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });
    await expect(generateHs256Key('ok', { byteLength: 16 })).rejects.toMatchObject({
      code: GLINT_ERROR_CODES.INVALID_KEY,
    });

    const hs = await generateHs256Key('len-check');
    expect(await verifyBytes(hs.verificationKey, utf8Encode('x'), new Uint8Array(10))).toBe(false);

    const errWithDetails = new GlintError(GLINT_ERROR_CODES.EXPIRED, 'expired', { maxAge: 10 });
    expect(errWithDetails.toJSON()).toEqual({
      name: 'GlintError',
      code: GLINT_ERROR_CODES.EXPIRED,
      message: 'expired',
      details: { maxAge: 10 },
    });
    const errPlain = new GlintError(GLINT_ERROR_CODES.EXPIRED, 'expired');
    expect(errPlain.toJSON()).toEqual({
      name: 'GlintError',
      code: GLINT_ERROR_CODES.EXPIRED,
      message: 'expired',
    });
  });
});
