/**
 * Fortium Identity OIDC Client
 *
 * Core OIDC mechanics: PKCE, code exchange, token validation, logout.
 * Framework-agnostic — used directly or via the Fastify plugin.
 */

import { webcrypto } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { FortiumClaims, OIDCState, TokenResponse, TokenResult, RefreshResult } from './types.js';
import { sanitizeLoginHint } from './login-hint.js';

// Node 18 doesn't expose crypto as a global in ESM
const cryptoImpl = globalThis.crypto ?? webcrypto;

const OIDC_ENDPOINTS = {
  authorization: '/oidc/auth',
  token: '/oidc/token',
  userinfo: '/oidc/me',
  jwks: '/.well-known/jwks.json',
  endSession: '/oidc/session/end',
} as const;

const ENFORCED_SCOPES = 'openid profile email fortium offline_access';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** OIDC `prompt` values generateAuthorizationUrl forwards. */
export const ALLOWED_PROMPTS: readonly string[] = Object.freeze(['login', 'select_account', 'consent', 'none']);

/** How the client authenticates to the token endpoint (RFC 6749 section 2.3.1). */
export type TokenEndpointAuthMethod = 'client_secret_basic' | 'client_secret_post';

export interface IdentityClientConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /**
   * Token endpoint authentication method. Default `client_secret_basic`
   * (HTTP Basic, the method RFC 6749 section 2.3.1 requires servers to
   * support). Set `client_secret_post` for an app whose Identity
   * registration still says post.
   */
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
}

/**
 * A non-2xx answer from the token endpoint to a refresh. The message holds the
 * status only, never the response body.
 */
export class TokenEndpointError extends Error {
  constructor(
    readonly statusCode: number,
    /** The body's `error` code (RFC 6749 section 5.2), when it has a well-formed one. */
    readonly oauthError?: string,
  ) {
    super(`Token refresh failed: HTTP ${statusCode}`);
    this.name = 'TokenEndpointError';
  }
}

/**
 * True only when Identity refused the grant: the sign-in has ended. Everything
 * else (network, 429, 5xx, other 4xx) means it could not be asked.
 */
export function isRefusedGrant(err: unknown): boolean {
  return err instanceof TokenEndpointError && err.statusCode === 400 && err.oauthError === 'invalid_grant';
}

/** application/x-www-form-urlencoded encoding of one value (RFC 6749 Appendix B). */
function formUrlEncode(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}

/** Extra authorization request parameters for generateAuthorizationUrl. */
export interface AuthorizationUrlOptions {
  /** OIDC `login_hint`, e.g. the email address to pre-fill. Dropped unless sanitizeLoginHint accepts it. */
  loginHint?: string;
  /** OIDC `prompt`. Dropped unless it is one of ALLOWED_PROMPTS. */
  prompt?: string;
}

export class IdentityClient {
  private issuer: string;
  private clientId: string;
  private clientSecret: string;
  private tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  private jwks: ReturnType<typeof createRemoteJWKSet> | null = null;

  constructor(config: IdentityClientConfig) {
    this.issuer = config.issuer;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    const method = config.tokenEndpointAuthMethod ?? 'client_secret_basic';
    if (method !== 'client_secret_basic' && method !== 'client_secret_post') {
      throw new TypeError(
        `tokenEndpointAuthMethod must be 'client_secret_basic' or 'client_secret_post', got '${String(method)}'`,
      );
    }
    this.tokenEndpointAuthMethod = method;
  }

  /**
   * Headers and body for a token endpoint POST, authenticating the client with
   * the configured method.
   *
   * Basic (RFC 6749 section 2.3.1): the client_id and client_secret are each
   * form-urlencoded, joined with ':' and base64 encoded. Neither goes in the
   * body: client_id is only required there when the client does not
   * authenticate with Basic (section 4.1.3), and oidc-provider takes it from
   * the header.
   * Post: client_id and client_secret go in the body, which is what the SDK always sent before.
   */
  private tokenRequest(params: Record<string, string>): { headers: Record<string, string>; body: string } {
    const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const body = new URLSearchParams(params);
    if (this.tokenEndpointAuthMethod === 'client_secret_basic') {
      const credentials = `${formUrlEncode(this.clientId)}:${formUrlEncode(this.clientSecret)}`;
      headers.Authorization = `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
    } else {
      body.set('client_id', this.clientId);
      body.set('client_secret', this.clientSecret);
    }
    return { headers, body: body.toString() };
  }

  /**
   * Get JWKS key set for token validation (cached after first call).
   */
  private getJWKS() {
    if (!this.jwks) {
      const jwksUri = new URL(OIDC_ENDPOINTS.jwks, this.issuer);
      this.jwks = createRemoteJWKSet(jwksUri);
    }
    return this.jwks;
  }

  /**
   * Generate OIDC authorization URL with PKCE.
   * Returns the URL to redirect the user to and the OIDC state to store in a cookie.
   *
   * `opts.prompt` is appended only when it is one of ALLOWED_PROMPTS, and
   * `opts.loginHint` only when sanitizeLoginHint accepts it (trimmed). Any
   * other value is dropped. Without opts the URL is the same as before 1.5.0.
   */
  async generateAuthorizationUrl(
    redirectUri: string,
    opts: AuthorizationUrlOptions = {},
  ): Promise<{ url: string; state: OIDCState }> {
    const stateBytes = new Uint8Array(32);
    const nonceBytes = new Uint8Array(32);
    const verifierBytes = new Uint8Array(32);
    cryptoImpl.getRandomValues(stateBytes);
    cryptoImpl.getRandomValues(nonceBytes);
    cryptoImpl.getRandomValues(verifierBytes);

    const state = base64URLEncode(stateBytes);
    const nonce = base64URLEncode(nonceBytes);
    const codeVerifier = base64URLEncode(verifierBytes);

    const encoder = new TextEncoder();
    const hashBuffer = await cryptoImpl.subtle.digest('SHA-256', encoder.encode(codeVerifier));
    const codeChallenge = base64URLEncode(new Uint8Array(hashBuffer));

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: redirectUri,
      scope: ENFORCED_SCOPES,
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    if (typeof opts.prompt === 'string' && ALLOWED_PROMPTS.includes(opts.prompt)) {
      params.set('prompt', opts.prompt);
    }
    const loginHint = sanitizeLoginHint(opts.loginHint);
    if (loginHint) {
      params.set('login_hint', loginHint);
    }

    const authUrl = new URL(OIDC_ENDPOINTS.authorization, this.issuer);
    authUrl.search = params.toString();

    return {
      url: authUrl.toString(),
      state: { state, nonce, codeVerifier, redirectUri, ts: Date.now() },
    };
  }

  /**
   * Exchange authorization code for tokens. Validates the ID token via JWKS.
   */
  async exchangeCode(code: string, oidcState: OIDCState): Promise<TokenResult> {
    const tokenUrl = new URL(OIDC_ENDPOINTS.token, this.issuer);

    const { headers, body } = this.tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: oidcState.redirectUri,
      code_verifier: oidcState.codeVerifier,
    });

    const response = await fetch(tokenUrl, { method: 'POST', headers, body });

    if (!response.ok) {
      const errorBody = await response.text();
      throw new Error(`Token exchange failed: ${response.status} - ${errorBody}`);
    }

    const tokens = (await response.json()) as TokenResponse;
    const claims = await this.validateIdToken(tokens.id_token, oidcState.nonce);

    return {
      idToken: tokens.id_token,
      accessToken: tokens.access_token,
      expiresIn: tokens.expires_in,
      refreshToken: tokens.refresh_token,
      claims,
    };
  }

  /**
   * Exchange refresh token for new tokens.
   *
   * @param timeoutMs - Give up after this long (default: no limit)
   * @throws TokenEndpointError on a non-2xx answer; a generic Error on
   *   timeout, network failure or an unreadable answer.
   */
  async refreshToken(refreshToken: string, timeoutMs?: number): Promise<RefreshResult> {
    const tokenUrl = new URL(OIDC_ENDPOINTS.token, this.issuer);

    const { headers, body } = this.tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers,
      body,
      ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
    });

    if (!response.ok) {
      let oauthError: string | undefined;
      try {
        const { error } = (await response.json()) as { error?: unknown };
        if (typeof error === 'string' && /^[a-z_]{1,64}$/.test(error)) oauthError = error;
      } catch {
        // body wasn't JSON; the status is all there is
      }
      throw new TokenEndpointError(response.status, oauthError);
    }

    let tokens: TokenResponse;
    try {
      tokens = (await response.json()) as TokenResponse;
    } catch {
      // A JSON parse error quotes the body, which may hold tokens.
      throw new Error('Token refresh failed: unreadable response');
    }

    return {
      idToken: tokens.id_token,
      accessToken: tokens.access_token,
      expiresIn: tokens.expires_in,
      refreshToken: tokens.refresh_token,
    };
  }

  /**
   * Request a narrow-audience access token via RFC 8693 token exchange.
   *
   * Used by the widget-token route to mint short-lived JWTs that downstream
   * services (e.g. ideas-api) can validate locally via JWKS. The calling
   * client must be allowlisted on Identity for the requested `audience`
   * via `oidc_clients.allowed_exchange_audiences` (migration 033).
   *
   * Trust model (Identity #63): the subject is the user's own Identity
   * access token, issued to this client. Identity resolves it and checks it
   * is valid, bound to the calling client, and on a live grant, so holding
   * the client secret alone no longer lets a caller mint a token for any
   * user. A bare user_id is refused here before any request is made.
   *
   * @param subjectAccessToken - The user's Identity access token (from the
   *   code exchange or a refresh), never a user_id
   * @param audience - Requested audience (must be in client's allowlist)
   * @param timeoutMs - Hard timeout (default 5000ms)
   * @returns Token response from Identity (raw OAuth shape)
   * @throws TypeError if `subjectAccessToken` is a UUID (a user_id);
   *   Error with `.statusCode` (number) and `.oauthError` (string) on
   *   non-2xx response; or a generic Error on timeout/network failure.
   */
  async requestWidgetToken(
    subjectAccessToken: string,
    audience: string,
    timeoutMs = 5000,
  ): Promise<{
    access_token: string;
    token_type: string;
    expires_in: number;
    issued_token_type?: string;
    scope?: string;
  }> {
    // Before 1.4.0 this argument was the user_id. Identity access tokens are
    // never UUID-shaped, so a UUID here is a caller that has not migrated.
    if (UUID_PATTERN.test(subjectAccessToken)) {
      throw new TypeError(
        'requestWidgetToken: subjectAccessToken must be the user\'s Identity access token, not a user_id',
      );
    }

    const tokenUrl = new URL(OIDC_ENDPOINTS.token, this.issuer);

    const { headers, body } = this.tokenRequest({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: subjectAccessToken,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      audience,
    });

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers,
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      let oauthError = 'invalid_request';
      let errorDescription = `Token exchange failed: HTTP ${response.status}`;
      try {
        const errorBody = (await response.json()) as { error?: string; error_description?: string };
        oauthError = errorBody.error || oauthError;
        errorDescription = errorBody.error_description || errorDescription;
      } catch {
        // body wasn't JSON; keep defaults
      }
      const err = new Error(errorDescription) as Error & {
        statusCode: number;
        oauthError: string;
      };
      err.statusCode = response.status;
      err.oauthError = oauthError;
      throw err;
    }

    return response.json() as Promise<{
      access_token: string;
      token_type: string;
      expires_in: number;
      issued_token_type?: string;
      scope?: string;
    }>;
  }

  /**
   * Validate ID token using JWKS. Checks issuer, audience, nonce, and fortium_user_id.
   */
  async validateIdToken(idToken: string, expectedNonce?: string): Promise<FortiumClaims> {
    const { payload } = await jwtVerify(idToken, this.getJWKS(), {
      issuer: this.issuer,
      audience: this.clientId,
    });

    const claims = payload as FortiumClaims;

    if (expectedNonce && claims.nonce !== expectedNonce) {
      throw new Error('Nonce mismatch');
    }

    if (!claims.fortium_user_id) {
      throw new Error('Missing fortium_user_id claim');
    }

    return claims;
  }

  /**
   * Validate access token (for API-to-API calls).
   */
  async validateAccessToken(accessToken: string): Promise<FortiumClaims> {
    const { payload } = await jwtVerify(accessToken, this.getJWKS(), {
      issuer: this.issuer,
      audience: this.clientId,
    });

    return payload as FortiumClaims;
  }

  /**
   * Build RP-initiated logout URL.
   *
   * Without an id_token_hint, client_id is sent so the provider can still
   * validate post_logout_redirect_uri. With a hint it is left off: apps that
   * share a cookie domain can hold another client's ID token, and a client_id
   * that differs from the hint's audience makes the provider reject logout.
   */
  getLogoutUrl(idTokenHint?: string, postLogoutRedirectUri?: string): string {
    const logoutUrl = new URL(OIDC_ENDPOINTS.endSession, this.issuer);
    const params = new URLSearchParams();

    if (idTokenHint) {
      params.set('id_token_hint', idTokenHint);
    } else {
      params.set('client_id', this.clientId);
    }
    if (postLogoutRedirectUri) {
      params.set('post_logout_redirect_uri', postLogoutRedirectUri);
    }

    logoutUrl.search = params.toString();
    return logoutUrl.toString();
  }
}

function base64URLEncode(buffer: Uint8Array): string {
  const base64 = btoa(String.fromCharCode(...buffer));
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
