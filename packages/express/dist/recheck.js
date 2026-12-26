/**
 * The hourly session re-check as Express middleware. Mount it on the app after
 * cookie-parser and before anything that reads the session:
 *
 *   const recheck = createSessionRecheck(identityOptions);
 *   app.use(cookieParser(secret));
 *   app.use(recheck);
 *   app.use('/auth', createIdentityRouter({ ...identityOptions, sessionRecheck: recheck }));
 */
import { authCookies, createSessionRecheckCore } from '@fortium/identity-client';
export function createSessionRecheck(opts) {
    // The Express plugin's cookies are always SameSite=lax.
    const cookieOptions = { cookiePrefix: opts.cookiePrefix, cookieDomain: opts.cookieDomain };
    const core = createSessionRecheckCore({ ...opts, ...cookieOptions, cookieSameSite: 'lax' });
    const { names, attributes } = authCookies(cookieOptions);
    const warn = (details) => console.log(JSON.stringify({ level: 'warn', msg: 'session re-check could not ask Identity', ...details }));
    const refused = (details) => console.log(JSON.stringify({ level: 'info', msg: 'session re-check refused the sign-in', ...details }));
    async function apply(req, res) {
        const cookies = req.signedCookies;
        if (!cookies) {
            throw new Error('createSessionRecheck: mount cookie-parser before this middleware');
        }
        const result = await core.check({
            sessionToken: cookies[names.authToken] || null,
            refreshToken: cookies[names.refreshToken] || null,
            mayRenew: opts.beforeRecheck && ((session, token) => opts.beforeRecheck(req, session, token)),
            warn,
            refused,
        });
        if (result.action === 'renew') {
            for (const { name, value, maxAge } of result.cookies) {
                res.cookie(name, value, { ...attributes, signed: true, maxAge: maxAge * 1000 });
                cookies[name] = value;
            }
        }
        else if (result.action === 'refuse') {
            for (const name of result.clear) {
                // All the attributes: a browser ignores a cross-site clear without SameSite=None.
                res.clearCookie(name, attributes);
                delete cookies[name];
            }
        }
    }
    const middleware = (req, res, next) => apply(req, res).then(() => next(), next);
    return Object.assign(middleware, {
        mintSession: core.mint,
        end: core.end,
        isEnded: core.isEnded,
        refresh: (_req, refreshToken, caller) => core.refresh(refreshToken, warn, caller, refused),
    });
}
