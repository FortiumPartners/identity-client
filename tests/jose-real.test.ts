import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { SignJWT, generateKeyPair, exportJWK } from 'jose';
import { createSessionToken, verifySessionToken } from '../packages/core/src/session.js';
import { verifyM2MToken } from '../packages/core/src/m2m.js';

/**
 * Runs the real jose library (no mock) through the two verification paths the
 * package uses: HS256 session tokens and JWKS-backed verification. Guards the
 * jose major-version upgrade, since m2m.test.ts mocks jose entirely.
 */

describe('real jose: session tokens', () => {
  const config = { jwtSecret: 'a-test-secret-of-sufficient-length', issuer: 'gateway' };
  const payload = { fortiumUserId: 'u1', email: 'a@example.com' } as any;

  it('round-trips a session token', async () => {
    const token = await createSessionToken(payload, config);
    const out = await verifySessionToken(token, config);
    expect(out?.fortiumUserId).toBe('u1');
    expect(out?.email).toBe('a@example.com');
  });

  it('rejects a token signed with a different secret', async () => {
    const token = await createSessionToken(payload, config);
    expect(await verifySessionToken(token, { ...config, jwtSecret: 'another-secret-of-sufficient-len' })).toBeNull();
  });

  it('rejects a token from a different issuer', async () => {
    const token = await createSessionToken(payload, config);
    expect(await verifySessionToken(token, { ...config, issuer: 'payouts' })).toBeNull();
  });
});

describe('real jose: remote JWKS verification', () => {
  let server: Server;
  let issuer: string;
  let privateKey: CryptoKey;
  let otherKey: CryptoKey;

  beforeAll(async () => {
    const pair = await generateKeyPair('RS256');
    privateKey = pair.privateKey;
    otherKey = (await generateKeyPair('RS256')).privateKey;
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
    server = createServer((req, res) => {
      if (req.url === '/.well-known/jwks.json') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ keys: [jwk] }));
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const sign = (key: CryptoKey, claims: Record<string, unknown> = {}) =>
    new SignJWT({ scope: 'read write', ...claims })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setSubject('agent-max')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(key);

  it('verifies a token signed by the published key', async () => {
    const out = await verifyM2MToken(await sign(privateKey), { issuer, requiredScopes: ['read'] });
    expect(out.sub).toBe('agent-max');
  });

  it('rejects a token signed by a key the JWKS does not publish', async () => {
    await expect(verifyM2MToken(await sign(otherKey), { issuer })).rejects.toThrow();
  });

  it('rejects a token missing a required scope', async () => {
    await expect(verifyM2MToken(await sign(privateKey), { issuer, requiredScopes: ['admin'] })).rejects.toThrow('Missing scope');
  });
});
