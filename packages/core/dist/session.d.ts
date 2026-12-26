/**
 * Session JWT management.
 *
 * Creates and verifies HS256 session JWTs stored in signed httpOnly cookies.
 * Each app sets its own issuer (e.g., 'gateway', 'payouts').
 */
import type { SessionPayload } from './types.js';
export interface SessionConfig {
    jwtSecret: string;
    issuer: string;
    expiresIn?: string;
}
/**
 * Create a signed HS256 session JWT.
 * The payload always includes fortiumUserId and email, plus any extra data
 * returned by the authorize hook.
 */
export declare function createSessionToken(payload: SessionPayload, config: SessionConfig): Promise<string>;
/**
 * Sign a session JWT with a given `iat` and `exp` (epoch seconds). The session
 * re-check uses it, where both are decided by when Identity last answered.
 */
export declare function signSessionClaims(claims: Record<string, unknown>, times: {
    iat: number;
    exp: number;
}, config: SessionConfig): Promise<string>;
/** `expiresIn` ('24h', '15 minutes') in seconds, read by the same parser that signs with it. */
export declare function sessionLifetimeSeconds(expiresIn: string): Promise<number>;
/** A session token this app signed, whether or not it has expired. */
export interface ReadSessionToken {
    session: SessionPayload & {
        iat: number;
        exp: number;
    };
    expired: boolean;
}
/**
 * Read a session JWT, telling an expired one from an invalid one. Returns null
 * unless the signature and issuer are right and the claims are a session's.
 */
export declare function readSessionToken(token: string, config: SessionConfig, now?: number): Promise<ReadSessionToken | null>;
/**
 * Verify a session JWT and return the payload, or null if invalid/expired.
 */
export declare function verifySessionToken(token: string, config: SessionConfig): Promise<SessionPayload | null>;
