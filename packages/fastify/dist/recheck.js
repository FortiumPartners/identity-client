/**
 * The hourly session re-check as a Fastify onRequest hook. Add it to the ROOT
 * instance after @fastify/cookie, which must be awaited:
 *
 *   const recheck = createSessionRecheck(identityOptions);
 *   await app.register(fastifyCookie, { secret });
 *   app.addHook('onRequest', recheck);
 *   await app.register(identityPlugin, { ...identityOptions, sessionRecheck: recheck });
 */
import '@fastify/cookie'; // Type augmentations for cookies
import { authCookies, createSessionRecheckCore } from '@fortium/identity-client';
export function createSessionRecheck(opts) {
    const core = createSessionRecheckCore(opts);
    const { names, attributes } = authCookies(opts);
    const warnOn = (request) => (details) => request.log.warn(details, 'session re-check could not ask Identity');
    const refusedOn = (request) => (details) => request.log.info(details, 'session re-check refused the sign-in');
    const hook = async (request, reply) => {
        // Failing loudly: a hook added ahead of the cookie parser would otherwise check nothing.
        if (!request.cookies) {
            throw new Error('createSessionRecheck: register @fastify/cookie (and await it) before adding this hook');
        }
        const unsign = (name) => {
            const raw = request.cookies[name];
            if (!raw)
                return null;
            const unsigned = request.unsignCookie(raw);
            return unsigned.valid && unsigned.value ? unsigned.value : null;
        };
        const result = await core.check({
            sessionToken: unsign(names.authToken),
            refreshToken: unsign(names.refreshToken),
            mayRenew: opts.beforeRecheck && ((session, token) => opts.beforeRecheck(request, session, token)),
            warn: warnOn(request),
            refused: refusedOn(request),
        });
        if (result.action === 'renew') {
            for (const { name, value, maxAge } of result.cookies) {
                reply.setCookie(name, value, { ...attributes, signed: true, maxAge });
                request.cookies[name] = reply.signCookie(value);
            }
        }
        else if (result.action === 'refuse') {
            for (const name of result.clear) {
                // All the attributes: a browser ignores a cross-site clear without SameSite=None.
                reply.clearCookie(name, attributes);
                delete request.cookies[name];
            }
        }
    };
    return Object.assign(hook, {
        mintSession: core.mint,
        end: core.end,
        isEnded: core.isEnded,
        refresh: (request, refreshToken, caller) => core.refresh(refreshToken, warnOn(request), caller, refusedOn(request)),
    });
}
