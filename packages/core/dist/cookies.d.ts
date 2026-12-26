/**
 * Names and attributes of the auth cookies, shared by the plugins and the
 * session re-check so that the two cannot drift.
 */
export interface AuthCookieOptions {
    cookiePrefix?: string;
    cookieDomain?: string;
    cookieSameSite?: 'lax' | 'strict' | 'none';
}
export declare function authCookies(opts: AuthCookieOptions): {
    name: (base: string) => string;
    names: {
        oidcState: string;
        authToken: string;
        idToken: string;
        refreshToken: string;
        accessToken: string;
        loginGuard: string;
    };
    /** Everything but maxAge (whose unit differs between the frameworks) and signed. */
    attributes: {
        domain?: string | undefined;
        httpOnly: boolean;
        secure: boolean;
        sameSite: "lax" | "strict" | "none";
        path: string;
    };
};
