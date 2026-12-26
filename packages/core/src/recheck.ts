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

import { createHash, randomUUID } from 'node:crypto';
import { IdentityClient, TokenEndpointError, isRefusedGrant } from './identity-client.js';
import type { TokenEndpointAuthMethod } from './identity-client.js';
import { readSessionToken, sessionLifetimeSeconds, signSessionClaims } from './session.js';
import { serializeAccessToken } from './access-token-cookie.js';
import { authCookies } from './cookies.js';
import type { AuthCookieOptions } from './cookies.js';
import type { FortiumClaims, RefreshResult, SessionPayload } from './types.js';

/** How long a session token is good for before Identity has to confirm it again. */
const TOKEN_SECONDS = 3600;
/** The longest a session runs, whatever sessionExpiresIn says. */
const SESSION_MAX_SECONDS = 86400;
/** How long a failure to ask Identity is remembered before it is asked again. */
const GRACE_SECONDS = 30;
/** How much longer than that a session honoured through a failure runs. */
const GRACE_MARGIN_SECONDS = 10;
const ASK_TIMEOUT_MS = 5000;
/** How long an answer is remembered, per refresh token and process. */
const REMEMBER_SECONDS = { confirmed: 30, refused: 3600, failed: GRACE_SECONDS } as const;
const MEMORY_LIMIT = 10_000;
const REFRESH_COOKIE_SECONDS = 7 * 86400;
// A sign-out outlasts every cookie a late response can bring back. The extra day covers how late it is.
const SIGN_OUT_SECONDS = REFRESH_COOKIE_SECONDS + SESSION_MAX_SECONDS;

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

export type RecheckResult =
  | { action: 'none' }
  | { action: 'renew'; cookies: RecheckCookie[] }
  | { action: 'refuse'; clear: string[] };

/** For a log line. Holds no token, secret or response body. */
type Report = (details: Record<string, unknown>) => void;

/** Who a renewal is for, for its log line: the user id, or the session token to read it from. */
export interface RefreshCaller {
  sessionToken?: string | null;
  subjectUserId?: string;
  audience?: string;
}

/** What a call to Identity needs to report how it went. */
interface Reporting {
  subjectUserId?: string;
  audience?: string;
  warn: Report;
  refused?: Report;
}

export interface RecheckInput {
  sessionToken: string | null;
  refreshToken: string | null;
  /** False leaves the request as it is. */
  mayRenew?: (session: SessionPayload, token: string) => boolean | Promise<boolean>;
  /** Called once for each call to Identity that could not be completed. */
  warn: Report;
  /** Called once for each sign-in Identity refuses, and when the refresh token is another person's. */
  refused?: Report;
}

/** What Identity said about one refresh token. `at` is epoch seconds. */
type Answer =
  | {
      kind: 'confirmed';
      at: number;
      tokens: RefreshResult;
      /** From the validated ID token. */
      claims: FortiumClaims;
    }
  | { kind: 'refused'; at: number }
  | { kind: 'failed'; at: number };

/** The answer as POST /refresh needs it. */
export type RefreshAnswer =
  | { kind: 'confirmed'; tokens: RefreshResult; claims: FortiumClaims }
  | { kind: 'refused' }
  | { kind: 'failed' };

/** `until` is absent while the call is pending. */
interface Remembered {
  answer: Promise<Answer>;
  until?: number;
  confirmed?: boolean;
  /** A sign-out: dropped only when nothing else can be. */
  ended?: boolean;
}

const refreshKey = (refreshToken: string) => createHash('sha256').update(refreshToken).digest('base64url');
// No hash contains a colon, so the two kinds of key cannot meet.
const sessionKey = (sessionId: string) => `sid:${sessionId}`;

/** A version 8 UUID. The prefix keeps it unrelated to refreshKey. */
function derivedId(from: string): string {
  const hex = createHash('sha256').update(`session_id:${from}`).digest('hex');
  return hex.replace(/^(.{8})(.{4})(.{3})(.{3})(.{12}).*$/, '$1-$2-8$3-8$4-$5');
}

/**
 * Every id a request's cookies name. A session_id is derived from the sign-in's
 * refresh token, which Identity does not rotate, so either cookie names the same
 * one and every copy of the session shares it. A token from before adoption has
 * none and stands for itself, by its signed part.
 */
function idsOf(session: SessionPayload | undefined, token: string | null, refreshToken: string | null): string[] {
  const ids: string[] = [];
  if (session) {
    ids.push(typeof session.session_id === 'string' ? session.session_id : derivedId(token!.replace(/\.[^.]*$/, '')));
  }
  if (refreshToken) ids.push(derivedId(refreshToken));
  return ids;
}

export function createSessionRecheckCore(config: SessionRecheckConfig) {
  const now = config.now ?? Date.now;
  const seconds = () => Math.floor(now() / 1000);
  const { names } = authCookies(config);
  const client = new IdentityClient({
    issuer: config.issuer,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    tokenEndpointAuthMethod: config.tokenEndpointAuthMethod,
  });
  const sessionConfig = { jwtSecret: config.jwtSecret, issuer: config.sessionIssuer };
  const lifetimeSeconds = async () =>
    Math.min(await sessionLifetimeSeconds(config.sessionExpiresIn || '24h'), SESSION_MAX_SECONDS);

  // Keyed on a hash of the refresh token, and for a sign-out on the session_id too.
  const limit = config.memoryLimit ?? MEMORY_LIMIT;
  const memory = new Map<string, Remembered>();

  function makeRoom() {
    if (memory.size < limit) return;
    const at = seconds();
    for (const [key, entry] of memory) {
      if (entry.until !== undefined && entry.until <= at) memory.delete(key);
    }
    if (memory.size < limit) return;
    // Still full: drop the oldest answer, then the oldest pending call, and a
    // sign-out only when there is nothing else. Maps iterate in insertion order.
    const entries = [...memory];
    const [key] =
      entries.find(([, entry]) => !entry.ended && entry.until !== undefined) ??
      entries.find(([, entry]) => !entry.ended) ??
      entries[0];
    memory.delete(key);
  }

  /** Remember a sign-out as a refusal. */
  function markEnded(key: string, until: number) {
    memory.delete(key);
    makeRoom();
    memory.set(key, { answer: Promise.resolve({ kind: 'refused', at: seconds() }), until, ended: true });
  }

  function isMarked(key: string): boolean {
    const entry = memory.get(key);
    return !!entry?.ended && seconds() < entry.until!;
  }

  const anyEnded = (ids: string[]) => ids.some((id) => isMarked(sessionKey(id)));

  /** Mark every copy of the session, for as long as its cookies can last. */
  async function endSession(sessionToken: string | null, refreshToken: string | null): Promise<void> {
    const end = seconds() + SIGN_OUT_SECONDS;
    // First, before anything is awaited.
    for (const id of idsOf(undefined, null, refreshToken)) markEnded(sessionKey(id), end);
    const read = sessionToken ? await readSessionToken(sessionToken, sessionConfig, now()) : null;
    if (!read) return;
    const { session_end: sessionEnd, exp } = read.session;
    const until = Math.max(typeof sessionEnd === 'number' ? sessionEnd : exp, end);
    for (const id of idsOf(read.session, sessionToken, refreshToken)) markEnded(sessionKey(id), until);
  }

  async function askIdentity(
    refreshToken: string,
    { subjectUserId, audience, warn, refused }: Reporting,
  ): Promise<Answer> {
    // One deadline for both steps: checking the ID token can fetch the signing keys.
    const deadline = AbortSignal.timeout(ASK_TIMEOUT_MS);
    const late = new Promise<never>((_, reject) => {
      deadline.addEventListener('abort', () => reject(deadline.reason), { once: true });
    });
    const confirm = async (): Promise<Answer> => {
      const tokens = await client.refreshToken(refreshToken, ASK_TIMEOUT_MS);
      if (!tokens.idToken) throw new Error('no ID token');
      const claims = await client.validateIdToken(tokens.idToken);
      return { kind: 'confirmed', at: seconds(), tokens, claims };
    };
    try {
      return await Promise.race([confirm(), late]);
    } catch (err) {
      if (isRefusedGrant(err)) {
        refused?.({ subjectUserId, audience });
        return { kind: 'refused', at: seconds() };
      }
      // Never the message: a parser's or a network library's can quote what was sent or received.
      const { code, name } = err as { code?: unknown; name?: unknown };
      warn({
        subjectUserId,
        audience,
        identityStatus: err instanceof TokenEndpointError ? err.statusCode : undefined,
        oauthError: err instanceof TokenEndpointError ? err.oauthError : undefined,
        reason: typeof code === 'string' ? code : name,
      });
      return { kind: 'failed', at: seconds() };
    }
  }

  // Requests holding the same refresh token share the call and its answer.
  // `reuseConfirmation` false asks again after a confirmation (not after a
  // refusal or a failure, and a pending call is shared either way).
  function ask(
    refreshToken: string,
    reporting: Reporting,
    reuseConfirmation: boolean,
  ): Promise<Answer> {
    const key = refreshKey(refreshToken);
    const known = memory.get(key);
    if (
      known &&
      (known.until === undefined || (seconds() < known.until && (reuseConfirmation || !known.confirmed)))
    ) {
      return known.answer;
    }

    memory.delete(key);
    makeRoom();
    const entry: Remembered = { answer: askIdentity(refreshToken, reporting) };
    memory.set(key, entry);
    void entry.answer.then((answer) => {
      entry.until = answer.at + REMEMBER_SECONDS[answer.kind];
      entry.confirmed = answer.kind === 'confirmed';
    });
    return entry.answer;
  }

  // The library's claims go on last: nothing in `claims` can override them.
  function sign(
    claims: Record<string, unknown>,
    fixed: { session_id: unknown; session_end: number },
    times: { iat: number; exp: number },
  ): Promise<string> {
    return signSessionClaims({ ...claims, ...fixed }, times, sessionConfig);
  }

  return {
    /**
     * The session token for a sign-in, or for POST /refresh, which passes the
     * request's current one as `previousToken`: its session_id is kept when it
     * is this app's, expired or not, and names the same person. Otherwise the id
     * comes from `refreshToken`, and is random when there is none.
     */
    async mint(
      payload: SessionPayload,
      refreshToken?: string | null,
      previousToken?: string | null,
    ): Promise<MintedSession> {
      const lifetime = await lifetimeSeconds();
      const iat = seconds();
      const sessionEnd = iat + lifetime;
      const previous = previousToken ? await readSessionToken(previousToken, sessionConfig, now()) : null;
      const kept =
        previous && previous.session.fortiumUserId === payload.fortiumUserId ? previous.session.session_id : undefined;
      const token = await sign(
        payload,
        { session_id: kept || (refreshToken ? derivedId(refreshToken) : randomUUID()), session_end: sessionEnd },
        { iat, exp: Math.min(iat + TOKEN_SECONDS, sessionEnd) },
      );
      return { token, maxAge: lifetime };
    },

    /**
     * For POST /refresh and /widget-token, which need fresh tokens: a remembered confirmation is
     * not reused, a remembered refusal or failure is, and its own answer is
     * remembered for the re-check.
     */
    async refresh(
      refreshToken: string,
      warn: Report,
      caller: RefreshCaller = {},
      refused?: Report,
    ): Promise<RefreshAnswer> {
      const { sessionToken, audience } = caller;
      const read = sessionToken ? await readSessionToken(sessionToken, sessionConfig, now()) : null;
      const subjectUserId = read?.session.fortiumUserId ?? caller.subjectUserId;
      const answer = await ask(refreshToken, { subjectUserId, audience, warn, refused }, false);
      return answer.kind === 'confirmed'
        ? { kind: 'confirmed', tokens: answer.tokens, claims: answer.claims }
        : { kind: answer.kind };
    },

    /**
     * The person signed out, or was refused: remember it, so that a request
     * already under way cannot bring the session back. The session token is
     * read when its signature is good, expired or not.
     */
    async end(sessionToken: string | null, refreshToken: string | null): Promise<void> {
      if (refreshToken) markEnded(refreshKey(refreshToken), seconds() + REMEMBER_SECONDS.refused);
      await endSession(sessionToken, refreshToken);
    },

    /** Whether end() was told about this session, by either cookie. */
    async isEnded(sessionToken: string | null, refreshToken: string | null): Promise<boolean> {
      const read = sessionToken ? await readSessionToken(sessionToken, sessionConfig, now()) : null;
      return anyEnded(idsOf(read?.session, sessionToken, refreshToken));
    },

    async check({ sessionToken, refreshToken, mayRenew, warn, refused }: RecheckInput): Promise<RecheckResult> {
      if (!sessionToken) return { action: 'none' };
      const read = await readSessionToken(sessionToken, sessionConfig, now());
      if (!read) return { action: 'none' };

      const { session, expired } = read;
      const refuse: RecheckResult = {
        action: 'refuse',
        clear: [names.authToken, names.idToken, names.refreshToken, names.accessToken],
      };
      // Every time, before "still valid": a signed-out session stays out.
      const ids = idsOf(session, sessionToken, refreshToken);
      if (anyEnded(ids)) return refuse;
      if (!expired && seconds() - session.iat < TOKEN_SECONDS) return { action: 'none' };
      // A token from before adoption has no session_end: its exp stands in.
      const sessionEnd = typeof session.session_end === 'number' ? session.session_end : session.exp;
      if (seconds() >= sessionEnd) return { action: 'none' };
      if (!refreshToken) return { action: 'none' };
      if (mayRenew && (await mayRenew(session, sessionToken)) === false) return { action: 'none' };

      const answer = await ask(refreshToken, { subjectUserId: session.fortiumUserId, warn, refused }, true);

      if (
        answer.kind === 'refused' ||
        (answer.kind === 'confirmed' && answer.claims.fortium_user_id !== session.fortiumUserId)
      ) {
        if (answer.kind === 'confirmed') {
          refused?.({ subjectUserId: session.fortiumUserId, refreshedUserId: answer.claims.fortium_user_id });
        }
        // Here, because the caller drops the cookies before a sign-out route can read them.
        // A refresh token that names another person is that person's: leave it alone.
        await endSession(sessionToken, answer.kind === 'refused' ? refreshToken : null);
        return refuse;
      }

      const at = seconds();
      // Counted from the answer, not from this request, so a remembered failure
      // cannot keep pushing the end further out.
      const times =
        answer.kind === 'confirmed'
          ? { iat: answer.at, exp: Math.min(answer.at + TOKEN_SECONDS, sessionEnd) }
          : { iat: session.iat, exp: Math.min(answer.at + GRACE_SECONDS + GRACE_MARGIN_SECONDS, sessionEnd) };
      const sessionId = session.session_id ?? derivedId(refreshToken);
      const token = await sign(session, { session_id: sessionId, session_end: sessionEnd }, times);
      const cookies: RecheckCookie[] = [{ name: names.authToken, value: token, maxAge: sessionEnd - at }];

      if (answer.kind === 'confirmed') {
        const { accessToken, expiresIn, refreshToken: returned } = answer.tokens;
        const accessMaxAge = answer.at + expiresIn - at;
        if (accessMaxAge > 0) {
          cookies.push({
            name: names.accessToken,
            value: serializeAccessToken(accessToken, expiresIn, session.fortiumUserId, answer.at * 1000),
            maxAge: accessMaxAge,
          });
        }
        if (returned) {
          cookies.push({ name: names.refreshToken, value: returned, maxAge: REFRESH_COOKIE_SECONDS });
        }
      }

      // The sign-out may have happened while this request waited.
      if (anyEnded(ids)) return refuse;
      return { action: 'renew', cookies };
    },
  };
}
