/**
 * The hourly session re-check as Express middleware. Mount it on the app after
 * cookie-parser and before anything that reads the session:
 *
 *   const recheck = createSessionRecheck(identityOptions);
 *   app.use(cookieParser(secret));
 *   app.use(recheck);
 *   app.use('/auth', createIdentityRouter({ ...identityOptions, sessionRecheck: recheck }));
 */

import type { Request, Response, NextFunction } from 'express';
import { authCookies, createSessionRecheckCore } from '@fortium/identity-client';
import type { MintedSession, RefreshAnswer, RefreshCaller, SessionPayload } from '@fortium/identity-client';
import type { IdentityPluginOptions } from './plugin.js';

export type SessionRecheckOptions = IdentityPluginOptions & {
  /**
   * Called when a session is due, with the session and token as they arrived.
   * Returning false means "do not renew": the request goes on unchanged.
   */
  beforeRecheck?: (req: Request, session: SessionPayload, token: string) => boolean | Promise<boolean>;
  /** Clock in epoch milliseconds (default: Date.now). For tests. */
  now?: () => number;
  /** How many answers and sign-outs are remembered (default: 10,000). For tests. */
  memoryLimit?: number;
};

export interface SessionRecheck {
  (req: Request, res: Response, next: NextFunction): Promise<void>;
  /** Used by createIdentityRouter's `sessionRecheck` option. */
  mintSession(
    payload: SessionPayload,
    refreshToken?: string | null,
    previousToken?: string | null,
  ): Promise<MintedSession>;
  /** Used by POST /refresh and /widget-token, so that they share the re-check's memory. */
  refresh(req: Request, refreshToken: string, caller?: RefreshCaller): Promise<RefreshAnswer>;
  /** Used by the sign-out routes and /refresh: remember that this session ended. */
  end(sessionToken: string | null, refreshToken: string | null): Promise<void>;
  /** Used before a route sets cookies, after it has awaited anything. */
  isEnded(sessionToken: string | null, refreshToken: string | null): Promise<boolean>;
}

export function createSessionRecheck(opts: SessionRecheckOptions): SessionRecheck {
  // The Express plugin's cookies are always SameSite=lax.
  const cookieOptions = { cookiePrefix: opts.cookiePrefix, cookieDomain: opts.cookieDomain };
  const core = createSessionRecheckCore({ ...opts, ...cookieOptions, cookieSameSite: 'lax' });
  const { names, attributes } = authCookies(cookieOptions);

  const warn = (details: Record<string, unknown>) =>
    console.log(JSON.stringify({ level: 'warn', msg: 'session re-check could not ask Identity', ...details }));
  const refused = (details: Record<string, unknown>) =>
    console.log(JSON.stringify({ level: 'info', msg: 'session re-check refused the sign-in', ...details }));

  async function apply(req: Request, res: Response): Promise<void> {
    const cookies = req.signedCookies;
    if (!cookies) {
      throw new Error('createSessionRecheck: mount cookie-parser before this middleware');
    }

    const result = await core.check({
      sessionToken: cookies[names.authToken] || null,
      refreshToken: cookies[names.refreshToken] || null,
      mayRenew: opts.beforeRecheck && ((session, token) => opts.beforeRecheck!(req, session, token)),
      warn,
      refused,
    });

    if (result.action === 'renew') {
      for (const { name, value, maxAge } of result.cookies) {
        res.cookie(name, value, { ...attributes, signed: true, maxAge: maxAge * 1000 });
        cookies[name] = value;
      }
    } else if (result.action === 'refuse') {
      for (const name of result.clear) {
        // All the attributes: a browser ignores a cross-site clear without SameSite=None.
        res.clearCookie(name, attributes);
        delete cookies[name];
      }
    }
  }

  const middleware = (req: Request, res: Response, next: NextFunction) =>
    apply(req, res).then(() => next(), next);

  return Object.assign(middleware, {
    mintSession: core.mint,
    end: core.end,
    isEnded: core.isEnded,
    refresh: (_req: Request, refreshToken: string, caller?: RefreshCaller) =>
      core.refresh(refreshToken, warn, caller, refused),
  });
}
