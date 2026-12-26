/**
 * Session JWT management.
 *
 * Creates and verifies HS256 session JWTs stored in signed httpOnly cookies.
 * Each app sets its own issuer (e.g., 'gateway', 'payouts').
 */

import { SignJWT, jwtVerify } from 'jose';
import type { JWTPayload } from 'jose';
import type { SessionPayload } from './types.js';

export interface SessionConfig {
  jwtSecret: string;
  issuer: string;
  expiresIn?: string; // Default: '24h'
}

/**
 * Create a signed HS256 session JWT.
 * The payload always includes fortiumUserId and email, plus any extra data
 * returned by the authorize hook.
 */
export async function createSessionToken(
  payload: SessionPayload,
  config: SessionConfig
): Promise<string> {
  const secret = new TextEncoder().encode(config.jwtSecret);

  return new SignJWT({ ...payload })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(config.expiresIn || '24h')
    .setIssuer(config.issuer)
    .sign(secret);
}

/**
 * Sign a session JWT with a given `iat` and `exp` (epoch seconds). The session
 * re-check uses it, where both are decided by when Identity last answered.
 */
export async function signSessionClaims(
  claims: Record<string, unknown>,
  times: { iat: number; exp: number },
  config: SessionConfig
): Promise<string> {
  const secret = new TextEncoder().encode(config.jwtSecret);

  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt(times.iat)
    .setExpirationTime(times.exp)
    .setIssuer(config.issuer)
    .sign(secret);
}

/** `expiresIn` ('24h', '15 minutes') in seconds, read by the same parser that signs with it. */
export async function sessionLifetimeSeconds(expiresIn: string): Promise<number> {
  let before: number;
  let probe: SignJWT;
  do {
    before = Math.floor(Date.now() / 1000);
    probe = new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setExpirationTime(expiresIn);
    // jose counts from its own reading of the clock: go again if a second ticked over.
  } while (Math.floor(Date.now() / 1000) !== before);
  const [, payload] = (await probe.sign(new Uint8Array(32))).split('.');
  return (JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { exp: number }).exp - before;
}

/** A session token this app signed, whether or not it has expired. */
export interface ReadSessionToken {
  session: SessionPayload & { iat: number; exp: number };
  expired: boolean;
}

/**
 * Read a session JWT, telling an expired one from an invalid one. Returns null
 * unless the signature and issuer are right and the claims are a session's.
 */
export async function readSessionToken(
  token: string,
  config: SessionConfig,
  now = Date.now()
): Promise<ReadSessionToken | null> {
  const secret = new TextEncoder().encode(config.jwtSecret);
  let payload: JWTPayload;
  let expired = false;
  try {
    ({ payload } = await jwtVerify(token, secret, { issuer: config.issuer, currentDate: new Date(now) }));
  } catch (err) {
    // jose checks the signature and the issuer before the expiry.
    const { code, payload: claims } = err as { code?: string; payload?: JWTPayload };
    if (code !== 'ERR_JWT_EXPIRED' || !claims) return null;
    payload = claims;
    expired = true;
  }

  if (!payload.fortiumUserId || !payload.email || typeof payload.iat !== 'number' || typeof payload.exp !== 'number') {
    return null;
  }

  return { session: payload as unknown as ReadSessionToken['session'], expired };
}

/**
 * Verify a session JWT and return the payload, or null if invalid/expired.
 */
export async function verifySessionToken(
  token: string,
  config: SessionConfig
): Promise<SessionPayload | null> {
  try {
    const secret = new TextEncoder().encode(config.jwtSecret);
    const { payload } = await jwtVerify(token, secret, {
      issuer: config.issuer,
    });

    if (!payload.fortiumUserId || !payload.email) {
      return null;
    }

    return payload as unknown as SessionPayload;
  } catch {
    return null;
  }
}
