/**
 * The hourly session re-check as a Fastify onRequest hook. Add it to the ROOT
 * instance after @fastify/cookie, which must be awaited:
 *
 *   const recheck = createSessionRecheck(identityOptions);
 *   await app.register(fastifyCookie, { secret });
 *   app.addHook('onRequest', recheck);
 *   await app.register(identityPlugin, { ...identityOptions, sessionRecheck: recheck });
 */

import type { FastifyRequest, FastifyReply } from 'fastify';
import '@fastify/cookie'; // Type augmentations for cookies
import { authCookies, createSessionRecheckCore } from '@fortium/identity-client';
import type { MintedSession, RefreshAnswer, RefreshCaller, SessionPayload } from '@fortium/identity-client';
import type { IdentityPluginOptions } from './plugin.js';

export type SessionRecheckOptions = IdentityPluginOptions & {
  /**
   * Called when a session is due, with the session and token as they arrived.
   * Returning false means "do not renew": the request goes on unchanged.
   */
  beforeRecheck?: (request: FastifyRequest, session: SessionPayload, token: string) => boolean | Promise<boolean>;
  /** Clock in epoch milliseconds (default: Date.now). For tests. */
  now?: () => number;
  /** How many answers and sign-outs are remembered (default: 10,000). For tests. */
  memoryLimit?: number;
};

export interface SessionRecheck {
  (request: FastifyRequest, reply: FastifyReply): Promise<void>;
  /** Used by identityPlugin's `sessionRecheck` option. */
  mintSession(
    payload: SessionPayload,
    refreshToken?: string | null,
    previousToken?: string | null,
  ): Promise<MintedSession>;
  /** Used by POST /refresh and /widget-token, so that they share the re-check's memory. */
  refresh(request: FastifyRequest, refreshToken: string, caller?: RefreshCaller): Promise<RefreshAnswer>;
  /** Used by the sign-out routes and /refresh: remember that this session ended. */
  end(sessionToken: string | null, refreshToken: string | null): Promise<void>;
  /** Used before a route sets cookies, after it has awaited anything. */
  isEnded(sessionToken: string | null, refreshToken: string | null): Promise<boolean>;
}

export function createSessionRecheck(opts: SessionRecheckOptions): SessionRecheck {
  const core = createSessionRecheckCore(opts);
  const { names, attributes } = authCookies(opts);

  const warnOn = (request: FastifyRequest) => (details: Record<string, unknown>) =>
    request.log.warn(details, 'session re-check could not ask Identity');
  const refusedOn = (request: FastifyRequest) => (details: Record<string, unknown>) =>
    request.log.info(details, 'session re-check refused the sign-in');

  const hook = async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    // Failing loudly: a hook added ahead of the cookie parser would otherwise check nothing.
    if (!request.cookies) {
      throw new Error('createSessionRecheck: register @fastify/cookie (and await it) before adding this hook');
    }
    const unsign = (name: string): string | null => {
      const raw = request.cookies[name];
      if (!raw) return null;
      const unsigned = request.unsignCookie(raw);
      return unsigned.valid && unsigned.value ? unsigned.value : null;
    };

    const result = await core.check({
      sessionToken: unsign(names.authToken),
      refreshToken: unsign(names.refreshToken),
      mayRenew: opts.beforeRecheck && ((session, token) => opts.beforeRecheck!(request, session, token)),
      warn: warnOn(request),
      refused: refusedOn(request),
    });

    if (result.action === 'renew') {
      for (const { name, value, maxAge } of result.cookies) {
        reply.setCookie(name, value, { ...attributes, signed: true, maxAge });
        request.cookies[name] = reply.signCookie(value);
      }
    } else if (result.action === 'refuse') {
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
    refresh: (request: FastifyRequest, refreshToken: string, caller?: RefreshCaller) =>
      core.refresh(refreshToken, warnOn(request), caller, refusedOn(request)),
  });
}
