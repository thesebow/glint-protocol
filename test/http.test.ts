import { describe, expect, it } from 'vitest';
import {
  generateHs256Key,
  GLINT_ERROR_CODES,
  GLINT_MEDIA_TYPE,
  KeyRing,
  normalizeHttpBinding,
  signHttpRequest,
  verifyHttpRequest,
} from '../src/index.js';

describe('HTTP request binding', () => {
  it('normalizes methods and URLs consistently', () => {
    expect(normalizeHttpBinding('post', 'https://api.example.com/webhooks/v1?a=1#frag')).toBe(
      'POST /webhooks/v1?a=1',
    );
    expect(normalizeHttpBinding('GET', '/status')).toBe('GET /status');
  });

  it('rejects protocol-relative URLs and non-HTTP schemes', () => {
    expect(() => normalizeHttpBinding('POST', '//evil.example/hook')).toThrow();
    expect(() => normalizeHttpBinding('POST', 'javascript:alert(1)')).toThrow();
    expect(() => normalizeHttpBinding('POST\r\nX-Inject: 1', '/hook')).toThrow();
  });

  it('signs and verifies requests and blocks cross-route/method replay', async () => {
    const now = 1_760_000_000_000;
    const hs = await generateHs256Key('http-k1');
    const ring = new KeyRing([hs.verificationKey]);

    const signed = await signHttpRequest({
      method: 'POST',
      url: 'https://api.example.com/webhooks/payments?env=live',
      type: 'payment.settled',
      iss: 'https://pay.example.com',
      ts: now,
      data: { amount: 2500 },
      key: hs.signingKey,
    });

    expect(signed.headers['content-type']).toBe(GLINT_MEDIA_TYPE);
    expect(signed.binding).toBe('POST /webhooks/payments?env=live');

    const verified = await verifyHttpRequest<{ amount: number }>({
      method: 'POST',
      url: '/webhooks/payments?env=live',
      body: signed.body,
      resolveKey: ring.asResolver(),
      algorithms: ['HS256'],
      nowMs: now + 500,
    });
    expect(verified.envelope.data.amount).toBe(2500);

    await expect(
      verifyHttpRequest({
        method: 'POST',
        url: '/webhooks/admin?env=live',
        body: signed.body,
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now + 500,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH });

    await expect(
      verifyHttpRequest({
        method: 'PUT',
        url: '/webhooks/payments?env=live',
        body: signed.body,
        resolveKey: ring.asResolver(),
        algorithms: ['HS256'],
        nowMs: now + 500,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH });

    await expect(
      signHttpRequest({
        method: 'POST',
        url: '/webhooks/payments',
        type: 'payment.settled',
        iss: 'https://pay.example.com',
        meta: { 'glint.http': 'GET /other' },
        data: {},
        key: hs.signingKey,
      }),
    ).rejects.toMatchObject({ code: GLINT_ERROR_CODES.HTTP_BINDING_MISMATCH });
  });
});
