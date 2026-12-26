/**
 * The hourly re-check with Identity (FortiumPartners/identity#342).
 *
 * A session token lives one hour. When it is due, the app asks Identity with
 * the refresh token whether it still stands behind the sign-in, and the token
 * is renewed, refused, or (when Identity could not be asked) honoured until
 * it can be asked again. A sign-out this process served is remembered, so a
 * request already under way cannot bring the session back. This file holds the
 * decision; the plugins only move cookies.
 */
import type { TokenEndpointAuthMethod } from './identity-client.js';
import type { AuthCookieOptions } from './cookies.js';
import type { FortiumClaims, RefreshResult, SessionPayload } from './types.js';
export interface SessionRecheckConfig extends AuthCookieOptions {
    issuer: string;
    clientId: string;
    clientSecret: string;
    tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
    jwtSecret: string;
    sessionIssuer: string;
    sessionExpiresIn?: string;
    /** Clock in epoch milliseconds (default: Date.now). For tests. */
    now?: () => number;
    /** How many answers and sign-outs are remembered (default: 10,000). For tests. */
    memoryLimit?: number;
}
/** A session token for the callback or POST /refresh to set, and its cookie's lifetime in seconds. */
export interface MintedSession {
    token: string;
    maxAge: number;
}
/** A cookie the re-check sets, `maxAge` in seconds. */
export interface RecheckCookie {
    name: string;
    value: string;
    maxAge: number;
}
export type RecheckResult = {
    action: 'none';
} | {
    action: 'renew';
    cookies: RecheckCookie[];
} | {
    action: 'refuse';
    clear: string[];
};
/** Where the re-check's log lines go. They hold no token, secret or response body. */
export type RecheckLog = (level: 'info' | 'warn', message: string, details: Record<string, unknown>) => void;
/** Who a renewal is for, for its log line. */
interface AskedFor {
    subjectUserId?: string;
    audience?: string;
}
/** The user id, or the session token to read it from. */
export type RefreshCaller = AskedFor & {
    sessionToken?: string | null;
};
export interface RecheckInput {
    sessionToken: string | null;
    refreshToken: string | null;
    /** False leaves the request as it is. */
    mayRenew?: (session: SessionPayload, token: string) => boolean | Promise<boolean>;
    /** Called once for each refusal, and for each call to Identity that could not be completed. */
    log: RecheckLog;
}
/** The answer as POST /refresh needs it. */
export type RefreshAnswer = {
    kind: 'confirmed';
    tokens: RefreshResult;
    claims: FortiumClaims;
} | {
    kind: 'refused';
} | {
    kind: 'failed';
};
export declare function createSessionRecheckCore(config: SessionRecheckConfig): {
    /**
     * The session token for a sign-in, or for POST /refresh, which passes the
     * request's current one as `previousToken`: its session_id is kept when it
     * is this app's, expired or not, and names the same person. Otherwise the id
     * comes from `refreshToken`, and is random when there is none.
     */
    mint(payload: SessionPayload, refreshToken?: string | null, previousToken?: string | null): Promise<MintedSession>;
    /**
     * For POST /refresh and /widget-token, which need fresh tokens: a remembered confirmation is
     * not reused, a remembered refusal or failure is, and its own answer is
     * remembered for the re-check.
     */
    refresh(refreshToken: string, { sessionToken, ...askedFor }: RefreshCaller, log: RecheckLog): Promise<RefreshAnswer>;
    /**
     * The person signed out, or was refused: remember it, so that a request
     * already under way cannot bring the session back. The session token is
     * read when its signature is good, expired or not.
     */
    end(sessionToken: string | null, refreshToken: string | null): Promise<void>;
    /** Whether end() was told about this session, by either cookie. */
    isEnded(sessionToken: string | null, refreshToken: string | null): Promise<boolean>;
    check({ sessionToken, refreshToken, mayRenew, log }: RecheckInput): Promise<RecheckResult>;
};
export {};
