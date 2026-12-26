/**
 * Fastify plugin for Fortium Identity OIDC authentication.
 *
 * Registers auth routes (/auth/login, /auth/callback, /auth/me, etc.)
 * and enforces the standard OIDC flow with signed httpOnly cookies.
 *
 * Apps customize behavior via hooks (authorize, getMe) — not by
 * reimplementing the OIDC flow.
 */
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import '@fastify/cookie';
import type { SessionRecheck } from './recheck.js';
import type { TokenEndpointAuthMethod, FortiumClaims, SessionPayload, M2MAuthOptions, M2MTokenPayload } from '@fortium/identity-client';
export interface IdentityPluginOptions {
    /** Identity issuer URL (e.g., https://identity.fortiumsoftware.com) */
    issuer: string;
    /** OIDC client ID */
    clientId: string;
    /** OIDC client secret */
    clientSecret: string;
    /**
     * How the client authenticates to Identity's token endpoint (default:
     * 'client_secret_basic'). Use 'client_secret_post' while the app's Identity
     * registration still says post.
     */
    tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
    /** Full callback URL (e.g., https://app.example.com/auth/callback) */
    callbackUrl: string;
    /** Frontend URL for redirects after login/logout */
    frontendUrl: string;
    /** Secret for signing session JWTs */
    jwtSecret: string;
    /** Issuer name for session JWTs (e.g., 'gateway', 'payouts') */
    sessionIssuer: string;
    /** Session JWT expiry (default: '24h') */
    sessionExpiresIn?: string;
    /** Cookie name prefix (default: '') */
    cookiePrefix?: string;
    /** Where to redirect after successful login (default: frontendUrl + '/dashboard') */
    postLoginPath?: string;
    /** Where Identity redirects after logout (default: frontendUrl + '/login') */
    postLogoutPath?: string;
    /** Cookie domain for cross-subdomain sharing (e.g., '.lxp.fortiumsoftware.com') */
    cookieDomain?: string;
    /**
     * SameSite attribute for auth cookies (default: 'lax').
     * Set to 'none' when the frontend and API are on cross-site origins
     * (e.g., separate onrender.com subdomains, which are cross-site because
     * onrender.com is on the Public Suffix List). 'none' requires Secure,
     * which the plugin already sets in production.
     */
    cookieSameSite?: 'lax' | 'strict' | 'none';
    /**
     * Seconds after a callback that ended in an error during which GET /auth/login
     * refuses to start a new authorization request and answers with a page
     * that has a "Try again" link instead (default: 30). A `prompt=login`
     * or `prompt=select_account` request is an explicit user action and is not
     * refused. After `login_required`, `interaction_required`,
     * `consent_required` or `account_selection_required` (the expected answers
     * to `prompt=none`) only a `prompt=none` request is refused, so the
     * interactive step that follows goes through. 0 turns the guard off.
     */
    loginGuardSeconds?: number;
    /**
     * The hook from createSessionRecheck(). Setting it makes session tokens last
     * one hour, renewed by that hook while Identity still stands behind the
     * sign-in. Without it, tokens are minted as before.
     */
    sessionRecheck?: SessionRecheck;
    /**
     * Called after Identity authenticates the user.
     * Use to check authorization (e.g., admin allowlist) and return extra session data.
     * Throw to reject the login. Return extra fields to include in the session JWT.
     */
    authorize?: (claims: FortiumClaims) => Promise<Record<string, unknown>>;
    /**
     * Called by GET /auth/me to build the response from the session.
     * If not provided, returns { user: { fortiumUserId, email } }.
     */
    getMe?: (session: SessionPayload) => Promise<Record<string, unknown>>;
    /**
     * Called by GET /auth/login when the query carries no valid `login_hint`,
     * to derive one server-side (e.g. from a signed cookie) instead of putting
     * an email address in a URL. The result is validated like the query
     * parameter and dropped when invalid. If it throws, the login proceeds
     * without a hint.
     */
    resolveLoginHint?: (request: FastifyRequest) => string | undefined | Promise<string | undefined>;
}
declare function identityPluginImpl(app: FastifyInstance, opts: IdentityPluginOptions): Promise<void>;
export declare const identityPlugin: typeof identityPluginImpl;
declare module 'fastify' {
    interface FastifyRequest {
        m2m?: M2MTokenPayload;
    }
}
/**
 * Creates a Fastify preHandler that validates Identity-issued M2M (client_credentials) JWTs.
 * Use on API routes that accept system-to-system Bearer tokens.
 */
export declare function createM2MAuth(opts: M2MAuthOptions): (request: FastifyRequest, reply: FastifyReply) => Promise<undefined>;
export {};
