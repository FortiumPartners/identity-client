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
    mintSession(payload: SessionPayload, refreshToken?: string | null, previousToken?: string | null): Promise<MintedSession>;
    /** Used by POST /refresh and /widget-token, so that they share the re-check's memory. */
    refresh(req: Request, refreshToken: string, caller?: RefreshCaller): Promise<RefreshAnswer>;
    /** Used by the sign-out routes and /refresh: remember that this session ended. */
    end(sessionToken: string | null, refreshToken: string | null): Promise<void>;
    /** Used before a route sets cookies, after it has awaited anything. */
    isEnded(sessionToken: string | null, refreshToken: string | null): Promise<boolean>;
}
export declare function createSessionRecheck(opts: SessionRecheckOptions): SessionRecheck;
