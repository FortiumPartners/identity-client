/**
 * Names and attributes of the auth cookies, shared by the plugins and the
 * session re-check so that the two cannot drift.
 */

export interface AuthCookieOptions {
  cookiePrefix?: string;
  cookieDomain?: string;
  cookieSameSite?: 'lax' | 'strict' | 'none';
}

export function authCookies(opts: AuthCookieOptions) {
  const prefix = opts.cookiePrefix || '';
  const name = (base: string) => (prefix ? `${prefix}_${base}` : base);
  const sameSite = opts.cookieSameSite || 'lax';
  // SameSite=None requires Secure per browser spec, so force it even outside
  // production.
  const secure = process.env.NODE_ENV === 'production' || sameSite === 'none';

  return {
    name,
    names: {
      oidcState: name('oidc_state'),
      authToken: name('auth_token'),
      idToken: name('id_token'),
      refreshToken: name('refresh_token'),
      // Distinct from the `access_token` apps set through extraCookies (Talent):
      // this one also records the token's expiry, which /widget-token needs.
      accessToken: name('identity_access_token'),
      loginGuard: name('login_guard'),
    },
    /** Everything but maxAge (whose unit differs between the frameworks) and signed. */
    attributes: {
      httpOnly: true,
      secure,
      sameSite,
      path: '/',
      ...(opts.cookieDomain ? { domain: opts.cookieDomain } : {}),
    },
  };
}
