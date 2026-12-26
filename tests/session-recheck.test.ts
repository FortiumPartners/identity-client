import { jest, describe, it, expect, beforeAll, beforeEach, afterEach } from '@jest/globals';
import { createHmac } from 'node:crypto';
import { Writable } from 'node:stream';
import type { AddressInfo } from 'node:net';
import express from 'express';
import cookieParser from 'cookie-parser';
import fastify from 'fastify';
import fastifyCookie from '@fastify/cookie';
import { SignJWT, decodeJwt, exportJWK, generateKeyPair } from 'jose';

/**
 * The hourly session re-check (identity#342), through both plugins and the real
 * cookie parsers. The app under test verifies the session itself with
 * verifySessionToken, which is the shape apps use.
 *
 * Identity is a stub on global.fetch (token endpoint and JWKS). Time is moved
 * by setTime(): it drives the hook's injected clock, and jest's fake Date keeps
 * jose and the app's own verification on the same one. No timers are faked.
 */

import { identityPlugin } from '../packages/fastify/src/plugin.js';
import { createSessionRecheck as createFastifyRecheck } from '../packages/fastify/src/recheck.js';
import { createIdentityRouter } from '../packages/express/src/plugin.js';
import { createSessionRecheck as createExpressRecheck } from '../packages/express/src/recheck.js';
import { IdentityClient, TokenEndpointError } from '../packages/core/src/identity-client.js';
import { createSessionRecheckCore } from '../packages/core/src/recheck.js';
import { createSessionToken, verifySessionToken } from '../packages/core/src/session.js';
import type { FortiumClaims } from '../packages/core/src/types.js';

const ISSUER = 'https://identity.example.com';
const CLIENT_ID = 'gateway';
const CLIENT_SECRET = 'client-secret-do-not-log';
const JWT_SECRET = 'session-jwt-secret-do-not-log-32-bytes';
const COOKIE_SECRET = 'cookie-secret-not-real';
const USER = '44a62931-8f59-416d-a482-058ee3e3ab86';
const OTHER = '0b9d5f0e-1111-4222-8333-944455556666';
const EMAIL = 'ada@fortium.test';
const REFRESH = 'refresh-token-do-not-log';
const ACCESS = 'access-token-do-not-log';
const BODY_MARKER = 'response-body-do-not-log';
const T0 = Date.UTC(2026, 0, 10, 12, 0, 0);
const T0s = T0 / 1000;

const realFetch = global.fetch;

// ---------------------------------------------------------------- clock
let nowMs = T0;
/** Seconds after sign-in. */
function setTime(seconds: number) {
  nowMs = T0 + seconds * 1000;
  jest.setSystemTime(nowMs);
}
const MIN = 60;

// ---------------------------------------------------------------- Identity
let privateKey: CryptoKey;
let strangerKey: CryptoKey;
let jwk: Record<string, unknown>;

type Answer = (init: RequestInit) => Promise<Response>;
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

async function idToken(userId: string, key = privateKey): Promise<string> {
  return new SignJWT({ fortium_user_id: userId, email: EMAIL })
    .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
    .setIssuer(ISSUER)
    .setAudience(CLIENT_ID)
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(key);
}

const tokenBody = (extra: Record<string, unknown>) => ({
  access_token: ACCESS,
  token_type: 'Bearer',
  expires_in: 900,
  ...extra,
});

const confirms = (userId = USER, extra: Record<string, unknown> = {}): Answer => async () =>
  json(200, tokenBody({ id_token: await idToken(userId), ...extra }));
const refuses: Answer = async () =>
  json(400, { error: 'invalid_grant', error_description: 'grant request is invalid' });
const rateLimited: Answer = async () => json(429, { error: 'too_many_requests', error_description: BODY_MARKER });

let answer: Answer;
let tokenCalls: number;
let jwksDown: boolean;
let jwksSlow: boolean;

/** Every way Identity can fail to answer. */
const OUTAGES: Array<[string, () => void]> = [
  [
    'network error',
    () => {
      answer = async () => {
        throw new TypeError(`fetch failed sending ${REFRESH}`);
      };
    },
  ],
  [
    'timeout',
    () => {
      jest.spyOn(AbortSignal, 'timeout').mockImplementation((ms) => {
        const controller = new AbortController();
        if (ms === 5000) setImmediate(() => controller.abort(new DOMException('timed out', 'TimeoutError')));
        return controller.signal;
      });
      // A silent Identity: it answers only if the caller never gives up.
      answer = (init) =>
        new Promise((resolve, reject) => {
          if (!init.signal) return void confirms()(init).then(resolve);
          init.signal.addEventListener('abort', () => reject(init.signal!.reason));
        });
    },
  ],
  ['429', () => void (answer = rateLimited)],
  ['503', () => void (answer = async () => json(503, { error: 'temporarily_unavailable', d: BODY_MARKER }))],
  ['401 invalid_client', () => void (answer = async () => json(401, { error: 'invalid_client', d: BODY_MARKER }))],
  ['400 other than invalid_grant', () => void (answer = async () => json(400, { error: 'invalid_request' }))],
  ['unreadable 200', () => void (answer = async () => new Response(`${BODY_MARKER} not json`, { status: 200 }))],
  [
    'signing keys unavailable',
    () => {
      jwksDown = true;
      answer = confirms();
    },
  ],
  [
    'signing keys that arrive after the deadline',
    () => {
      jest.spyOn(AbortSignal, 'timeout').mockImplementation((ms) => {
        const controller = new AbortController();
        if (ms === 5000) setTimeout(() => controller.abort(new DOMException('timed out', 'TimeoutError')), 100);
        return controller.signal;
      });
      jwksSlow = true;
      answer = confirms();
    },
  ],
  ['no ID token', () => void (answer = async () => json(200, tokenBody({})))],
  [
    'ID token that does not validate',
    () => void (answer = async () => json(200, tokenBody({ id_token: await idToken(USER, strangerKey) }))),
  ],
];

// ---------------------------------------------------------------- apps
interface AppConfig {
  /** Install the hook on the app (default true). */
  hook?: boolean;
  /** Pass it to the plugin as sessionRecheck (default true). */
  mint?: boolean;
  options?: Record<string, unknown>;
  /** Fastify only. */
  onSend?: () => Promise<void>;
}

interface Reply {
  status: number;
  location?: string;
  body: any;
  setCookies: string[];
  retryAfter?: string;
}

interface App {
  request(method: 'GET' | 'POST', url: string, cookie?: string, headers?: Record<string, string>): Promise<Reply>;
  /** The Cookie header value that carries `value` as a signed cookie. */
  sign(value: string): string;
  close(): Promise<void>;
}

/** session_ids the app has recorded as signed out. */
const signedOut = new Set<string>();
/** Requests that have got as far as asking, through the hook or POST /refresh. */
let arrived: number;

/** Count arrivals, so that a test can hold Identity's answer until all are in. */
function counted<T extends { refresh: (...args: any[]) => unknown }>(options: any, create: (o: any) => T): T {
  const beforeRecheck = options.beforeRecheck;
  const recheck = create({
    ...options,
    beforeRecheck: (...args: unknown[]) => {
      arrived++;
      return beforeRecheck ? beforeRecheck(...args) : true;
    },
  });
  const refresh = recheck.refresh;
  recheck.refresh = (...args: unknown[]) => {
    arrived++;
    return refresh(...args);
  };
  return recheck;
}

/** The /slow route answers only once this resolves. */
let slowGate: Promise<void>;
let slowArrived: boolean;

async function until(condition: () => boolean) {
  while (!condition()) await new Promise((resolve) => setImmediate(resolve));
}
let logs: string[];
let cookiePrefix = '';

const baseOptions = () => ({
  issuer: ISSUER,
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  callbackUrl: 'https://app.test/auth/callback',
  frontendUrl: 'https://app.test',
  jwtSecret: JWT_SECRET,
  sessionIssuer: 'gateway',
  now: () => nowMs,
});

/** What an app does with a session cookie or Bearer token of its own accord. */
async function appAuth(token: string | undefined) {
  const session = token ? await verifySessionToken(token, { jwtSecret: JWT_SECRET, issuer: 'gateway' }) : null;
  if (!session || signedOut.has(session.session_id as string)) return { status: 401, body: { token: null } };
  return { status: 200, body: { session, token } };
}

const authName = () => (cookiePrefix ? `${cookiePrefix}_auth_token` : 'auth_token');

async function expressApp(config: AppConfig = {}): Promise<App> {
  const options = { ...baseOptions(), ...config.options } as any;
  const recheck = counted(options, createExpressRecheck);
  const app = express();
  app.use(cookieParser(COOKIE_SECRET));
  if (config.hook !== false) app.use(recheck);
  // The app reads the session before the router is mounted.
  app.get('/app', async (req, res) => {
    const bearer = req.headers.authorization?.replace('Bearer ', '');
    const result = await appAuth(bearer ?? (req.signedCookies[authName()] || undefined));
    res.status(result.status).json(result.body);
  });
  app.get('/slow', async (req, res) => {
    slowArrived = true;
    await slowGate;
    res.json({});
  });
  app.use('/auth', createIdentityRouter({ ...options, sessionRecheck: config.mint === false ? undefined : recheck }));
  app.use((err: Error, _req: unknown, res: express.Response, _next: unknown) => {
    res.status(500).json({ message: err.message });
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const { port } = server.address() as AddressInfo;

  return {
    async request(method, url, cookie, headers = {}) {
      const res = await realFetch(`http://127.0.0.1:${port}${url}`, {
        method,
        redirect: 'manual',
        headers: { ...headers, ...(cookie ? { cookie } : {}) },
      });
      const text = await res.text();
      return {
        status: res.status,
        body: text.startsWith('{') ? JSON.parse(text) : text,
        setCookies: res.headers.getSetCookie(),
        retryAfter: res.headers.get('retry-after') ?? undefined,
      };
    },
    sign: (value) =>
      encodeURIComponent(
        `s:${value}.${createHmac('sha256', COOKIE_SECRET).update(value).digest('base64').replace(/=+$/, '')}`,
      ),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function fastifyApp(config: AppConfig = {}): Promise<App> {
  const options = { ...baseOptions(), ...config.options } as any;
  const recheck = counted(options, createFastifyRecheck);
  const stream = new Writable({
    write(chunk, _enc, done) {
      logs.push(String(chunk));
      done();
    },
  });
  const app = fastify({ logger: { level: 'debug', stream } });
  await app.register(fastifyCookie, { secret: COOKIE_SECRET });
  if (config.hook !== false) app.addHook('onRequest', recheck);
  if (config.onSend) app.addHook('onSend', config.onSend);
  app.get('/app', async (request, reply) => {
    const bearer = request.headers.authorization?.replace('Bearer ', '');
    const raw = request.cookies[authName()];
    const unsigned = raw ? request.unsignCookie(raw) : undefined;
    const result = await appAuth(bearer ?? (unsigned?.valid ? (unsigned.value ?? undefined) : undefined));
    return reply.status(result.status).send(result.body);
  });
  app.get('/slow', async (_request, reply) => {
    slowArrived = true;
    await slowGate;
    return reply.send({});
  });
  await app.register(
    async (scope) => {
      await scope.register(identityPlugin, {
        ...options,
        sessionRecheck: config.mint === false ? undefined : recheck,
      });
    },
    { prefix: '/auth' },
  );

  return {
    async request(method, url, cookie, headers = {}) {
      const res = await app.inject({ method, url, headers: { ...headers, ...(cookie ? { cookie } : {}) } });
      const set = res.headers['set-cookie'];
      return {
        status: res.statusCode,
        location: res.headers.location as string | undefined,
        body: res.body.startsWith('{') ? JSON.parse(res.body) : res.body,
        setCookies: Array.isArray(set) ? set : set ? [set] : [],
        retryAfter: res.headers['retry-after'] as string | undefined,
      };
    },
    sign: (value) => encodeURIComponent(app.signCookie(value)),
    close: () => app.close(),
  };
}

// ---------------------------------------------------------------- browser
type Jar = Record<string, string>;

const cookieHeader = (jar: Jar) =>
  Object.entries(jar)
    .map(([name, value]) => `${name}=${value}`)
    .join('; ');

const isClear = (line: string) => /^[^=]+=;/.test(line) || /Max-Age=0\b/.test(line);
const nameOf = (line: string) => line.slice(0, line.indexOf('='));

function store(jar: Jar, reply: Reply): Jar {
  const next = { ...jar };
  for (const line of reply.setCookies) {
    if (isClear(line)) delete next[nameOf(line)];
    else next[nameOf(line)] = line.split(';')[0].slice(nameOf(line).length + 1);
  }
  return next;
}

/** The session JWT inside a signed auth cookie, from either framework. */
function jwtIn(value: string): string {
  const signed = decodeURIComponent(value).replace(/^s:/, '');
  return signed.slice(0, signed.lastIndexOf('.'));
}
const claimsIn = (jar: Jar) => decodeJwt(jwtIn(jar[authName()])) as Record<string, any>;
const lineFor = (reply: Reply, name: string) => reply.setCookies.find((line) => nameOf(line) === name);

/** Sign in through the real /login and /callback. */
async function signIn(
  app: App,
  { jar = {} as Jar, userId = USER, refreshToken = REFRESH } = {},
): Promise<{ jar: Jar; callback: Reply }> {
  jest.spyOn(IdentityClient.prototype, 'exchangeCode').mockResolvedValue({
    idToken: 'fake.id.token',
    accessToken: ACCESS,
    expiresIn: 900,
    refreshToken,
    claims: { fortium_user_id: userId, email: EMAIL } as FortiumClaims,
  });
  const login = await app.request('GET', '/auth/login', cookieHeader(jar));
  const pending = store(jar, login);
  const state = decodeURIComponent(pending[Object.keys(pending).find((name) => name.endsWith('oidc_state'))!]);
  const stateParam = /"state":"([^"]+)"/.exec(state)![1];
  const callback = await app.request('GET', `/auth/callback?code=c&state=${stateParam}`, cookieHeader(pending));
  return { jar: store(pending, callback), callback };
}

/** A session token from before the app adopted the re-check, with its refresh cookie. */
async function preAdoption(app: App): Promise<Jar> {
  const token = await createSessionToken(
    { fortiumUserId: USER, email: EMAIL },
    { jwtSecret: JWT_SECRET, issuer: 'gateway', expiresIn: '24h' },
  );
  return { auth_token: app.sign(token), refresh_token: app.sign(REFRESH) };
}

// ---------------------------------------------------------------- tests
beforeAll(async () => {
  const pair = await generateKeyPair('RS256');
  privateKey = pair.privateKey;
  strangerKey = (await generateKeyPair('RS256')).privateKey;
  jwk = { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
});

describe.each([
  ['Express', expressApp],
  ['Fastify', fastifyApp],
] as const)('%s session re-check', (framework, build) => {
  const apps: App[] = [];
  let app: App;

  async function make(config?: AppConfig) {
    const built = await build(config);
    apps.push(built);
    return built;
  }

  const get = (jar: Jar, url = '/app', target = app) => target.request('GET', url, cookieHeader(jar));

  beforeEach(async () => {
    jest.useFakeTimers({
      now: T0,
      doNotFake: [
        'hrtime',
        'nextTick',
        'performance',
        'queueMicrotask',
        'setImmediate',
        'clearImmediate',
        'setInterval',
        'clearInterval',
        'setTimeout',
        'clearTimeout',
      ],
    });
    nowMs = T0;
    tokenCalls = 0;
    arrived = 0;
    slowArrived = false;
    jwksDown = false;
    jwksSlow = false;
    answer = confirms();
    cookiePrefix = '';
    signedOut.clear();
    logs = [];
    for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      jest.spyOn(console, level).mockImplementation((...args) => void logs.push(args.map(String).join(' ')));
    }
    global.fetch = (async (input: unknown, init: RequestInit = {}) => {
      if (String(input).endsWith('/.well-known/jwks.json')) {
        if (jwksSlow) await new Promise((resolve) => setTimeout(resolve, 300));
        return jwksDown ? json(500, {}) : json(200, { keys: [jwk] });
      }
      tokenCalls++;
      return answer(init);
    }) as typeof fetch;
    app = await make();
  });

  afterEach(async () => {
    await Promise.all(apps.splice(0).map((built) => built.close()));
    global.fetch = realFetch;
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  describe('LOGIC', () => {
    it('a sign-in mints a one-hour token in a cookie that lasts to session_end', async () => {
      const { jar, callback } = await signIn(app);
      expect(claimsIn(jar)).toMatchObject({ iat: T0s, exp: T0s + 3600, session_end: T0s + 86400 });
      expect(claimsIn(jar).session_id).toMatch(/^[0-9a-f-]{36}$/);
      expect(lineFor(callback, 'auth_token')).toContain('Max-Age=86400');
    });

    it('makes no call at 59 minutes and one at 61, keeping the payload and session_end', async () => {
      const authorize = async () => ({ authTime: 1234 });
      app = await make({ options: { authorize } });
      const { jar } = await signIn(app);

      setTime(59 * MIN);
      const early = await get(jar);
      expect(early.status).toBe(200);
      expect(early.setCookies).toEqual([]);
      expect(tokenCalls).toBe(0);

      setTime(61 * MIN);
      const due = await get(jar);
      expect(tokenCalls).toBe(1);
      expect(due.status).toBe(200);
      // App code reads the new token in this same request.
      expect(due.body.session).toMatchObject({
        iat: T0s + 61 * MIN,
        exp: T0s + 61 * MIN + 3600,
        session_end: T0s + 86400,
        authTime: 1234,
      });
      const next = store(jar, due);
      expect(claimsIn(next)).toEqual(due.body.session);
      expect(lineFor(due, 'auth_token')).toContain(`Max-Age=${86400 - 61 * MIN}`);
      expect(lineFor(due, 'identity_access_token')).toContain('Max-Age=900');
      expect(next.refresh_token).toBe(jar.refresh_token);
    });

    it('stores a refresh token that comes back', async () => {
      const { jar } = await signIn(app);
      answer = confirms(USER, { refresh_token: 'next-refresh-token' });
      setTime(61 * MIN);
      const next = store(jar, await get(jar));
      expect(decodeURIComponent(next.refresh_token)).toContain('next-refresh-token');
    });

    it('session_end does not move, and no token outlives it', async () => {
      const { jar: first } = await signIn(app);
      let jar = first;
      for (const at of [2 * 3600, 8 * 3600, 86400 - 100]) {
        setTime(at);
        jar = store(jar, await get(jar));
        expect(claimsIn(jar).session_end).toBe(T0s + 86400);
      }
      expect(claimsIn(jar).exp).toBe(T0s + 86400);

      tokenCalls = 0;
      setTime(86400);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(0);
    });

    it.each([
      ['2h', 7200],
      ['7d', 86400],
    ])('sessionExpiresIn %s ends the session after %i seconds', async (sessionExpiresIn, seconds) => {
      app = await make({ options: { sessionExpiresIn } });
      const { jar, callback } = await signIn(app);
      expect(claimsIn(jar).session_end).toBe(T0s + seconds);
      expect(lineFor(callback, 'auth_token')).toContain(`Max-Age=${seconds}`);
    });

    it('without sessionRecheck and without the hook, tokens are minted as before and last a day', async () => {
      app = await make({ hook: false, mint: false });
      const { jar, callback } = await signIn(app);
      expect(Object.keys(claimsIn(jar)).sort()).toEqual(['email', 'exp', 'fortiumUserId', 'iat', 'iss']);
      expect(claimsIn(jar).exp - claimsIn(jar).iat).toBe(86400);
      expect(lineFor(callback, 'auth_token')).toContain('Max-Age=86400');

      setTime(23 * 3600);
      expect((await get(jar)).status).toBe(200);
      expect(tokenCalls).toBe(0);
    });

    it('the injected clock decides when a session is due', async () => {
      app = await make({ options: { now: () => nowMs + 61 * MIN * 1000 } });
      await get(await preAdoption(app));
      expect(tokenCalls).toBe(1);
    });

    it('re-checks a token from before adoption once it is an hour old, with its exp as session_end', async () => {
      const jar = await preAdoption(app);
      setTime(59 * MIN);
      await get(jar);
      expect(tokenCalls).toBe(0);

      setTime(61 * MIN);
      const next = store(jar, await get(jar));
      expect(tokenCalls).toBe(1);
      expect(claimsIn(next)).toMatchObject({ exp: T0s + 61 * MIN + 3600, session_end: T0s + 86400 });
      expect(claimsIn(next).session_id).toMatch(/^[0-9a-f-]{36}$/);
    });

    it('a token from before adoption is asked about again after a 30-second grace', async () => {
      answer = rateLimited;
      const jar = await preAdoption(app);
      setTime(61 * MIN);
      const graced = store(jar, await get(jar));
      expect(claimsIn(graced)).toMatchObject({ exp: T0s + 61 * MIN + 40, session_end: T0s + 86400 });

      answer = refuses;
      setTime(61 * MIN + 31);
      expect((await get(graced)).status).toBe(401);
      expect(tokenCalls).toBe(2);
    });

    it('beforeRecheck returning false leaves the request as it arrived', async () => {
      const seen: unknown[] = [];
      app = await make({
        options: {
          beforeRecheck: (req: any, session: any, token: string) => {
            seen.push([typeof req.headers, session.session_id, token]);
            return false;
          },
        },
      });
      const { jar } = await signIn(app);
      setTime(61 * MIN);
      const res = await get(jar);
      expect(res.status).toBe(401);
      expect(res.setCookies).toEqual([]);
      expect(tokenCalls).toBe(0);
      expect(seen).toEqual([['object', claimsIn(jar).session_id, jwtIn(jar.auth_token)]]);
    });
  });

  describe('BYPASS', () => {
    it('deleting the refresh cookie: the token expires within the hour and is not renewed', async () => {
      const { jar } = await signIn(app);
      delete jar.refresh_token;
      setTime(59 * MIN);
      expect((await get(jar)).status).toBe(200);
      setTime(61 * MIN);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(0);
    });

    it('sending the token as Authorization: Bearer: same token, same hour', async () => {
      const { jar } = await signIn(app);
      const headers = { authorization: `Bearer ${jwtIn(jar.auth_token)}` };
      setTime(59 * MIN);
      expect((await app.request('GET', '/app', undefined, headers)).status).toBe(200);
      setTime(61 * MIN);
      expect((await app.request('GET', '/app', undefined, headers)).status).toBe(401);
      expect(tokenCalls).toBe(0);
      // Nor is the header swapped when the cookie beside it is renewed.
      expect((await app.request('GET', '/app', cookieHeader(jar), headers)).status).toBe(401);
    });

    it.each([
      ['429', rateLimited],
      ['confirmation', confirms()],
    ])('many requests after a %s make one call per 30 seconds', async (_name, reply) => {
      const { jar } = await signIn(app);
      answer = reply;
      for (let i = 0; i < 20; i++) {
        setTime(61 * MIN + i);
        await get(jar);
      }
      expect(tokenCalls).toBe(1);
      setTime(61 * MIN + 30);
      await get(jar);
      expect(tokenCalls).toBe(2);
    });

    it('a refusal sticks: for good to the session, for an hour to the refresh token alone', async () => {
      const jar = await preAdoption(app);
      const refreshOnly = () =>
        app.request('POST', '/auth/refresh', cookieHeader({ refresh_token: jar.refresh_token }));
      answer = refuses;
      setTime(61 * MIN);
      await get(jar);
      answer = rateLimited;
      setTime(61 * MIN + 3599);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(1);
      setTime(61 * MIN + 3600);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(1);
      expect((await refreshOnly()).status).toBe(503);
      expect(tokenCalls).toBe(2);
    });

    it('replaying a 30-second token: it lasts 40 seconds at most', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(61 * MIN);
      const graced = store(jar, await get(jar));
      delete graced.refresh_token;
      setTime(61 * MIN + 39);
      expect((await get(graced)).status).toBe(200);
      setTime(61 * MIN + 40);
      expect((await get(graced)).status).toBe(401);
    });

    it('replaying the token from before the refusal: it expires within its hour', async () => {
      const { jar } = await signIn(app);
      setTime(30 * MIN);
      answer = refuses;
      const replay = { auth_token: jar.auth_token };
      expect((await get(replay)).status).toBe(200);
      setTime(61 * MIN);
      expect((await get(replay)).status).toBe(401);
    });
  });

  describe('AUTHZ', () => {
    const CLEARED = ['auth_token', 'id_token', 'identity_access_token', 'refresh_token'];

    it.each([
      ['invalid_grant', refuses],
      ['an ID token naming another user', confirms(OTHER)],
    ])('%s ends the session in the same request', async (_name, reply) => {
      // A token that is still valid, so only the hook can turn the app away.
      const jar = await preAdoption(app);
      expect((await get(jar)).status).toBe(200);
      answer = reply;
      setTime(61 * MIN);
      const res = await get(jar);
      expect(res.status).toBe(401);
      expect(res.setCookies.filter(isClear).map(nameOf).sort()).toEqual(CLEARED);
      expect(store(jar, res)).toEqual({});
    });

    it('one sign-in confirmed for one person refuses a session naming another', async () => {
      const { jar } = await signIn(app);
      const token = await createSessionToken(
        { fortiumUserId: OTHER, email: EMAIL },
        { jwtSecret: JWT_SECRET, issuer: 'gateway' },
      );
      setTime(61 * MIN);
      expect((await get(jar)).status).toBe(200);
      // Same refresh token, so the answer is remembered; it is judged per session.
      expect((await get({ ...jar, auth_token: app.sign(token) })).status).toBe(401);
      expect(tokenCalls).toBe(1);
    });

    it('a tampered cookie causes no call', async () => {
      const { jar } = await signIn(app);
      const forged = await createSessionToken(
        { fortiumUserId: USER, email: EMAIL },
        { jwtSecret: 'some-other-secret-of-sufficient-length', issuer: 'gateway' },
      );
      const foreign = await createSessionToken(
        { fortiumUserId: USER, email: EMAIL },
        { jwtSecret: JWT_SECRET, issuer: 'another-app' },
      );
      setTime(61 * MIN);
      for (const auth_token of [`${jar.auth_token.slice(0, -4)}AAAA`, app.sign(forged), app.sign(foreign)]) {
        setTime(61 * MIN);
        const res = await get({ ...jar, auth_token });
        expect(res.status).toBe(401);
        expect(res.setCookies).toEqual([]);
      }
      expect(tokenCalls).toBe(0);
    });
  });

  describe('OUTAGE', () => {
    it.each(OUTAGES)('%s keeps the person signed in for 30 seconds, then the next call decides', async (_n, fail) => {
      const { jar } = await signIn(app);
      fail();
      setTime(61 * MIN);
      const res = await get(jar);
      expect(res.status).toBe(200);
      expect(res.body.session).toMatchObject({ iat: T0s, exp: T0s + 61 * MIN + 40, session_end: T0s + 86400 });
      expect(res.setCookies.map(nameOf)).toEqual(['auth_token']);
      expect(tokenCalls).toBe(1);

      // Within the window: no second call, and the end does not slide.
      setTime(61 * MIN + 20);
      expect((await get(jar)).body.session.exp).toBe(T0s + 61 * MIN + 40);
      expect(tokenCalls).toBe(1);

      jest.mocked(console.log).mockClear();
      jwksDown = false;
      answer = refuses;
      setTime(61 * MIN + 30);
      expect((await get(store(jar, res))).status).toBe(401);
      expect(tokenCalls).toBe(2);
    });

    it('logs one warning per failed call, at warn level, with no token in it', async () => {
      const { jar } = await signIn(app);
      OUTAGES[0][1]();
      logs = [];
      setTime(61 * MIN);
      await Promise.all([get(jar), get(jar)]);
      await get(jar);
      const ours = logs.filter((line) => line.includes('session re-check'));
      expect(ours).toHaveLength(1);
      expect(JSON.parse(ours[0]).level).toBe(framework === 'Express' ? 'warn' : 40);
      expect(ours[0]).not.toContain(REFRESH);
    });

    it('honours nothing past session_end', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(86400 - 10);
      const graced = store(jar, await get(jar));
      expect(claimsIn(graced).exp).toBe(T0s + 86400);
      setTime(86400);
      expect((await get(graced)).status).toBe(401);
    });
  });

  describe('RACE', () => {
    it('ten simultaneous requests make one call and see one outcome', async () => {
      const jar = await preAdoption(app);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      answer = async (init) => {
        await gate;
        return confirms()(init);
      };
      setTime(61 * MIN);
      const requests = Array.from({ length: 10 }, () => get(jar));
      await until(() => arrived === 10 && tokenCalls > 0);
      release();
      const results = await Promise.all(requests);
      expect(tokenCalls).toBe(1);
      expect(results.map((r) => r.status)).toEqual(Array(10).fill(200));
      expect(new Set(results.map((r) => r.body.token)).size).toBe(1);
    });
  });

  describe('SHAPE', () => {
    it("the plugin's own routes see the renewed session", async () => {
      const { jar } = await signIn(app);
      setTime(61 * MIN);
      const res = await get(jar, '/auth/me');
      expect(res.status).toBe(200);
      expect(tokenCalls).toBe(1);
    });

    if (framework === 'Express') {
      it('extraCookies keep the cookie prefix, at sign-in and on /refresh', async () => {
        cookiePrefix = 'talent';
        const extraCookies = () => ({ access_token: { value: 'x', maxAge: 60 } });
        app = await make({ options: { cookiePrefix, extraCookies } });
        const { jar, callback } = await signIn(app);
        expect(lineFor(callback, 'talent_access_token')).toContain('Max-Age=60');
        const refreshed = await app.request('POST', '/auth/refresh', cookieHeader(jar));
        expect(lineFor(refreshed, 'talent_access_token')).toContain('Max-Age=60');
      });
    }

    const attributes = (line: string) =>
      line
        .split('; ')
        .slice(1)
        .filter((part) => !/^(Max-Age|Expires)=/.test(part))
        .sort();

    it('with a prefix and a domain, Set-Cookie attributes equal the callback’s', async () => {
      cookiePrefix = 'lxp';
      app = await make({
        options: { cookiePrefix, cookieDomain: '.example.com', cookieSameSite: 'none' },
      });
      const { jar, callback } = await signIn(app);
      const expected = attributes(lineFor(callback, 'lxp_auth_token')!);
      expect(expected).toContain('Domain=.example.com');
      // The Express plugin is always SameSite=Lax.
      expect(expected).toContain(framework === 'Express' ? 'SameSite=Lax' : 'SameSite=None');

      setTime(61 * MIN);
      const renewed = await get(jar);
      expect(renewed.status).toBe(200);
      expect(renewed.setCookies.map(nameOf).sort()).toEqual(['lxp_auth_token', 'lxp_identity_access_token']);
      for (const line of renewed.setCookies) expect(attributes(line)).toEqual(expected);

      answer = refuses;
      setTime(3 * 3600);
      const refused = await get(store(jar, renewed));
      expect(refused.status).toBe(401);
      expect(refused.setCookies).toHaveLength(4);
      for (const line of refused.setCookies) expect(attributes(line)).toEqual(expected);
    });
  });

  /** An authorize hook that accepts the sign-in and refuses everything after it. */
  const acceptsOnce = () => {
    let calls = 0;
    return async () => {
      if (calls++) throw new Error('not_authorized');
      return {};
    };
  };

  describe.each([
    ['with', true],
    ['without', false],
  ])('POST /refresh %s sessionRecheck', (_w, mint) => {
    const post = (jar: Jar) => app.request('POST', '/auth/refresh', cookieHeader(jar));

    beforeEach(async () => {
      app = await make({ hook: false, mint });
    });

    it.each([
      ['invalid_grant', () => void (answer = refuses), () => ({})],
      ['an authorize hook error', () => {}, () => ({ authorize: acceptsOnce() })],
    ])('%s clears the cookies and answers 401', async (_name, fail, options) => {
      app = await make({ hook: false, mint, options: options() });
      const { jar } = await signIn(app);
      fail();
      const res = await post(jar);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('REFRESH_FAILED');
      expect(store(jar, res)).toEqual({});
    });

    // Without sessionRecheck the route has no deadline of its own.
    const notHere = ['timeout', 'no ID token', ...(mint ? [] : ['signing keys that arrive after the deadline'])];
    it.each(OUTAGES.filter(([name]) => !notHere.includes(name)))(
      '%s keeps the cookies and answers 503',
      async (_name, fail) => {
        const { jar } = await signIn(app);
        fail();
        const res = await post(jar);
        expect(res.status).toBe(503);
        expect(res.retryAfter).toBe('30');
        expect(res.setCookies).toEqual([]);
      },
    );
  });

  describe('REFRESH-MEMORY', () => {
    const post = (jar: Jar) => app.request('POST', '/auth/refresh', cookieHeader(jar));
    /** The refresh cookie alone, so the hook has no session to re-check first. */
    const bare = (jar: Jar): Jar => ({ refresh_token: jar.refresh_token });

    it('50 /refresh calls with a failing Identity make one call per 30 seconds', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      for (let i = 0; i < 50; i++) {
        setTime(i / 2);
        const res = await post(jar);
        expect([res.status, res.retryAfter, res.setCookies]).toEqual([503, '30', []]);
      }
      expect(tokenCalls).toBe(1);
      setTime(30);
      await post(jar);
      expect(tokenCalls).toBe(2);
    });

    it('a refusal seen by /refresh makes the next re-check refuse with no call', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      setTime(59 * MIN);
      expect((await post(jar)).status).toBe(401);
      answer = rateLimited;
      setTime(61 * MIN);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(1);
    });

    it('a refusal seen by a re-check makes /refresh refuse with no call', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      setTime(61 * MIN);
      expect((await get(jar)).status).toBe(401);
      answer = confirms();
      const res = await post(bare(jar));
      expect([res.status, res.body.error.code]).toEqual([401, 'REFRESH_FAILED']);
      expect(store(jar, res)).toEqual({});
      expect(tokenCalls).toBe(1);
    });

    it('a failure seen by a re-check makes /refresh answer 503 with no call', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(61 * MIN);
      await get(jar);
      answer = confirms();
      expect((await post(bare(jar))).status).toBe(503);
      expect(tokenCalls).toBe(1);
    });

    it.each([
      ['a re-check', 'app'],
      ['/refresh', 'refresh'],
    ])('a call %s started is shared', async (_name, first) => {
      const { jar } = await signIn(app);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      answer = async (init) => {
        await gate;
        return confirms()(init);
      };
      setTime(61 * MIN);
      const recheck = () => get(jar);
      const refresh = () => post(bare(jar));
      const [start, join] = first === 'app' ? [recheck, refresh] : [refresh, recheck];
      const one = start();
      await until(() => tokenCalls === 1);
      const two = join();
      await until(() => arrived === 2);
      release();
      expect((await Promise.all([one, two])).map((r) => r.status)).toEqual([200, 200]);
      expect(tokenCalls).toBe(1);
    });

    it('a confirmation is not reused: /refresh gets fresh tokens and runs authorize', async () => {
      let authorized = 0;
      app = await make({ options: { authorize: async () => ({ run: ++authorized }) } });
      const { jar } = await signIn(app);
      setTime(61 * MIN);
      await get(jar);
      expect((await post(bare(jar))).status).toBe(200);
      expect((await post(bare(jar))).status).toBe(200);
      expect(tokenCalls).toBe(3);
      expect(authorized).toBe(3);
    });

    // The adopted shape: the hook runs first, on the same request.
    it('due session, confirmed: the re-check and /refresh each ask, and session_id stays', async () => {
      const { jar } = await signIn(app);
      setTime(61 * MIN);
      const res = await post(jar);
      expect(res.status).toBe(200);
      expect(tokenCalls).toBe(2);
      expect(claimsIn(store(jar, res)).session_id).toBe(claimsIn(jar).session_id);
    });

    it('due session, refused: the hook signs out first, so /refresh finds no refresh token', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      setTime(61 * MIN);
      const res = await post(jar);
      expect([res.status, res.body.error.code]).toEqual([401, 'NO_REFRESH_TOKEN']);
      expect(store(jar, res)).toEqual({});
      expect(tokenCalls).toBe(1);
    });

    it('due session, failed: one call, and 503 with the 30-second token set', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(61 * MIN);
      const res = await post(jar);
      expect([res.status, res.retryAfter]).toEqual([503, '30']);
      expect(claimsIn(store(jar, res)).exp).toBe(T0s + 61 * MIN + 40);
      expect(tokenCalls).toBe(1);
    });

    it('no ID token is a failure to ask', async () => {
      const { jar } = await signIn(app);
      answer = async () => json(200, tokenBody({}));
      expect((await post(jar)).status).toBe(503);
    });
  });

  /** Hold Identity's answer until the returned function is called. */
  function holdIdentity(reply = confirms()) {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    answer = async (init) => {
      await gate;
      return reply(init);
    };
    return release;
  }

  const refreshCall = (jar: Jar) => app.request('POST', '/auth/refresh', cookieHeader(jar));
  const logout = (jar: Jar) => app.request('POST', '/auth/logout', cookieHeader(jar));
  const only = (jar: Jar, name: string): Jar => ({ [name]: jar[name] });
  const widgetPath = '/auth/widget-token?audience=ideas-api';
  /** Without the access token cookie, /widget-token has to renew. */
  const widget = ({ identity_access_token: _dropped, ...jar }: Jar) => get(jar, widgetPath);
  const cookiesSet = (reply: Reply) => reply.setCookies.filter((line) => !isClear(line)).map(nameOf);

  describe('SIGN-OUT', () => {
    describe.each([
      ['POST /logout', 'POST', '/auth/logout'],
      ['GET /logout', 'GET', '/auth/logout'],
      ['GET /switch-account', 'GET', '/auth/switch-account'],
    ] as const)('%s', (_name, method, url) => {
      const signOut = (jar: Jar) => app.request(method, url, cookieHeader(jar));

      // Which of the two answers first varies; the browser ends signed out either way.
      it('with a re-check pending, sent with every cookie: the browser ends signed out', async () => {
        const { jar } = await signIn(app);
        const release = holdIdentity();
        setTime(61 * MIN);
        const pending = get(jar);
        await until(() => tokenCalls === 1);
        const out = signOut(jar);
        await until(() => arrived === 2);
        release();
        const [first, second] = await Promise.all([pending, out]);
        // The worst order: the pending request's cookies reach the browser last.
        const resurrected = store(store(jar, second), first);
        const next = await get(resurrected);
        expect(next.status).toBe(401);
        expect(store(resurrected, next)).toEqual({});
      });

      it.each(['auth_token', 'refresh_token'])(
        'finishing while a re-check is pending, known by the %s: that request ends signed out',
        async (name) => {
          const { jar } = await signIn(app);
          const release = holdIdentity();
          setTime(61 * MIN);
          const pending = get(jar);
          await until(() => tokenCalls === 1);
          await signOut(only(jar, name));
          release();
          const res = await pending;
          expect(res.status).toBe(401);
          expect(cookiesSet(res)).toEqual([]);
          expect(store(jar, res)).toEqual({});
        },
      );

      it('after the re-check, before a slow handler answers: the resurrected cookies are refused', async () => {
        const { jar } = await signIn(app);
        let release!: () => void;
        slowGate = new Promise<void>((resolve) => (release = resolve));
        setTime(61 * MIN);
        const pending = get(jar, '/slow');
        await until(() => slowArrived);
        const out = await signOut(jar);
        release();
        const resurrected = store(store(jar, out), await pending);
        expect(resurrected.auth_token).toBeDefined();
        const next = await get(resurrected);
        expect(next.status).toBe(401);
        expect(store(resurrected, next)).toEqual({});
      });
    });

    it('a session from before adoption, signed out as its first re-check answers, stays out', async () => {
      app = await make({ options: { beforeRecheck: (req: any) => !/logout/.test(req.url) } });
      const jar = await preAdoption(app);
      let release!: () => void;
      slowGate = new Promise<void>((resolve) => (release = resolve));
      setTime(61 * MIN);
      const pending = get(jar, '/slow');
      await until(() => slowArrived);
      const out = await logout(jar);
      release();
      const resurrected = store(store(jar, out), await pending);
      expect(resurrected.auth_token).toBeDefined();
      expect((await get(resurrected)).status).toBe(401);
    });

    it('switch-account: a second person signs in, and the first stays out', async () => {
      const { jar } = await signIn(app);
      let release!: () => void;
      slowGate = new Promise<void>((resolve) => (release = resolve));
      setTime(61 * MIN);
      const pending = get(jar, '/slow');
      await until(() => slowArrived);
      const out = await app.request('GET', '/auth/switch-account', cookieHeader(jar));
      release();
      const resurrected = store(store(jar, out), await pending);

      const second = await signIn(app, { jar: resurrected, userId: OTHER, refreshToken: 'second-refresh' });
      expect((await get(resurrected)).status).toBe(401);
      answer = confirms(OTHER);
      setTime(3 * 3600);
      const res = await get(second.jar);
      expect(res.status).toBe(200);
      expect(res.body.session.fortiumUserId).toBe(OTHER);
    });

    it('a refusal in /refresh ends the session for copies of its cookie', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      expect((await refreshCall(jar)).status).toBe(401);
      expect((await get(only(jar, 'auth_token'))).status).toBe(401);
      expect(tokenCalls).toBe(1);
    });

    it('an authorize error in /refresh ends the session despite a remembered confirmation', async () => {
      app = await make({ options: { authorize: acceptsOnce() } });
      const { jar } = await signIn(app);
      setTime(61 * MIN);
      const renewed = store(jar, await get(jar));
      expect((await refreshCall(jar)).status).toBe(401);
      expect((await get(renewed)).status).toBe(401);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(2);
    });

    it('an authorize error also holds for the refresh token, without the session_id', async () => {
      app = await make({ options: { authorize: acceptsOnce() } });
      const old = await preAdoption(app);
      await signIn(app);
      setTime(61 * MIN);
      expect((await refreshCall(only(old, 'refresh_token'))).status).toBe(401);
      expect((await get(old)).status).toBe(401);
      expect(tokenCalls).toBe(1);
    });

    it.each(['auth_token', 'refresh_token'])(
      '/refresh pending when a sign-out known by the %s lands answers 401 and sets nothing',
      async (name) => {
        const { jar } = await signIn(app);
        const release = holdIdentity();
        const pending = refreshCall(jar);
        await until(() => tokenCalls === 1);
        await logout(only(jar, name));
        release();
        const res = await pending;
        expect([res.status, res.body.error?.code]).toEqual([401, 'REFRESH_FAILED']);
        expect(cookiesSet(res)).toEqual([]);
      },
    );

    it('a sign-out sent with an older copy of the cookie holds past that copy’s session_end', async () => {
      const { jar } = await signIn(app);
      setTime(23 * 3600);
      const renewed = store(jar, await refreshCall(jar));
      expect(claimsIn(renewed).session_end).toBe(T0s + 47 * 3600);
      await logout(jar);
      // Past the older copy's end, and past the hour a refresh token is remembered for.
      setTime(24 * 3600 + 10 * MIN);
      expect((await get(renewed)).status).toBe(401);
    });

    it('a sign-out the hook itself refuses still holds for a request under way', async () => {
      const { jar } = await signIn(app);
      let release!: () => void;
      slowGate = new Promise<void>((resolve) => (release = resolve));
      setTime(61 * MIN);
      const pending = get(jar, '/slow');
      await until(() => slowArrived);
      setTime(62 * MIN);
      answer = refuses;
      const out = await logout(jar);
      release();
      const resurrected = store(store(jar, out), await pending);
      expect(resurrected.auth_token).toBeDefined();
      expect((await get(resurrected)).status).toBe(401);
    });

    it('a sign-out known by the refresh token alone holds for a request under way', async () => {
      const { jar } = await signIn(app);
      let release!: () => void;
      slowGate = new Promise<void>((resolve) => (release = resolve));
      answer = confirms(USER, { refresh_token: REFRESH });
      setTime(61 * MIN);
      const pending = get(jar, '/slow');
      await until(() => slowArrived);
      const out = await logout(only(jar, 'refresh_token'));
      release();
      const resurrected = store(store(jar, out), await pending);
      expect(resurrected.auth_token).toBeDefined();
      expect((await get(resurrected)).status).toBe(401);
      expect((await get(only(resurrected, 'auth_token'))).status).toBe(401);
    });

    it('a session from before adoption, re-checked twice, is one session to a sign-out', async () => {
      const jar = await preAdoption(app);
      let release!: () => void;
      slowGate = new Promise<void>((resolve) => (release = resolve));
      setTime(61 * MIN);
      const pending = get(jar, '/slow');
      await until(() => slowArrived);
      // Past the 30 seconds a confirmation is remembered for.
      setTime(62 * MIN);
      const second = store(jar, await get(jar));
      expect(tokenCalls).toBe(2);
      const out = await logout(second);
      release();
      const resurrected = store(store(second, out), await pending);
      expect(resurrected.auth_token).toBeDefined();
      expect((await get(resurrected)).status).toBe(401);
      // A valid UUID (version 8), for a list that checks.
      expect(claimsIn(second).session_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
    });

    // Every way a sign-out can meet a response that reaches the browser after it.
    const BOTH = ['auth_token', 'refresh_token'];
    const SESSIONS: Record<string, () => Promise<Jar>> = {
      'from a sign-in': async () => (await signIn(app)).jar,
      'from before adoption': () => preAdoption(app),
      'from a /refresh with no session cookie': async () => {
        const { jar } = await signIn(app);
        return store(jar, await refreshCall(only(jar, 'refresh_token')));
      },
    };
    const LATE: Record<string, { at: number; call: (jar: Jar) => Promise<Reply> }> = {
      're-check': { at: 61 * MIN, call: (jar) => get(jar) },
      '/refresh': { at: 10 * MIN, call: (jar) => refreshCall(jar) },
      '/refresh with no session cookie': { at: 10 * MIN, call: (jar) => refreshCall(only(jar, 'refresh_token')) },
      '/widget-token': { at: 10 * MIN, call: (jar) => widget(jar) },
    };
    const matrix = Object.keys(SESSIONS).flatMap((session) =>
      Object.keys(LATE).flatMap((late) =>
        [BOTH, ['auth_token'], ['refresh_token']]
          // Documented limit: nothing links a token from before adoption to its refresh token.
          .filter((known) => session !== 'from before adoption' || known.includes('refresh_token'))
          .map((known) => [session, late, known.join(' and ')] as const),
      ),
    );
    it.each(matrix)('MATRIX: a session %s, a late %s, a sign-out known by %s', async (session, late, known) => {
      for (const returned of [{ refresh_token: REFRESH }, {}]) {
        // Straight away, once a refused refresh token is no longer remembered, and
        // when only the refresh cookie, which lasts 7 days, is still good.
        for (const later of [0, 2 * 3600, 6 * 86400]) {
          app = await make();
          setTime(0);
          answer = confirms(USER, returned);
          const jar = await SESSIONS[session]();
          setTime(LATE[late].at);
          const response = await LATE[late].call(jar);
          expect([late, response.status]).toEqual([late, 200]);
          const names = known.split(' and ');
          const out = await logout(Object.fromEntries(names.map((name) => [name, jar[name]])));
          const resurrected = store(store(jar, out), response);
          expect(cookiesSet(response)).not.toEqual([]);
          setTime(LATE[late].at + 60 + later);
          const statuses = [(await get(resurrected)).status, (await refreshCall(resurrected)).status];
          if (resurrected.auth_token) statuses.push((await get(only(resurrected, 'auth_token'))).status);
          expect([returned, later, ...statuses]).toEqual([returned, later, ...statuses.map(() => 401)]);
        }
      }
    });

    it('a /widget-token renewal pending at sign-out sets nothing', async () => {
      const { jar } = await signIn(app);
      const release = holdIdentity();
      const pending = widget(jar);
      await until(() => tokenCalls === 1);
      await logout(jar);
      release();
      const res = await pending;
      expect(res.status).toBe(401);
      expect(cookiesSet(res)).toEqual([]);
    });

    it('a full memory drops confirmations and failures before a sign-out', async () => {
      app = await make({ options: { memoryLimit: 3 } });
      const { jar } = await signIn(app);
      await logout(jar);
      for (let i = 0; i < 6; i++) {
        answer = i % 2 ? rateLimited : confirms();
        await refreshCall({ refresh_token: app.sign(`filler-${i}`) });
      }
      expect((await get(only(jar, 'auth_token'))).status).toBe(401);
      expect((await refreshCall(only(jar, 'refresh_token'))).status).toBe(401);
      expect(tokenCalls).toBe(6);
    });
  });

  describe('WIDGET-MEMORY', () => {
    /** A session that is not due, beside the same refresh token. */
    async function freshSession(jar: Jar): Promise<Jar> {
      const token = await createSessionToken(
        { fortiumUserId: USER, email: EMAIL },
        { jwtSecret: JWT_SECRET, issuer: 'gateway' },
      );
      return { auth_token: app.sign(token), refresh_token: jar.refresh_token };
    }

    it('20 calls with a failing Identity make one call', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      for (let i = 0; i < 20; i++) expect((await widget(jar)).status).toBe(503);
      expect(tokenCalls).toBe(1);
    });

    it('its refusal makes the next re-check refuse with no call', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      setTime(59 * MIN);
      expect((await widget(jar)).status).toBe(401);
      answer = rateLimited;
      setTime(61 * MIN);
      expect((await get(jar)).status).toBe(401);
      expect(tokenCalls).toBe(1);
    });

    it.each([
      ['refusal', refuses, 401],
      ['failure', rateLimited, 503],
    ])('a %s seen by a re-check answers it with no call', async (_name, reply, status) => {
      const { jar } = await signIn(app);
      answer = reply;
      setTime(61 * MIN);
      await get(jar);
      answer = confirms();
      expect((await widget(await freshSession(jar))).status).toBe(status);
      expect(tokenCalls).toBe(1);
    });
  });

  describe.each([
    ['with', true],
    ['without', false],
  ])('POST /refresh %s sessionRecheck, after the ID token', (_w, mint) => {
    it('validates it once: a later signing-key failure signs nobody out', async () => {
      const extraCookies = (_tokens: unknown, claims: FortiumClaims) => ({
        who: { value: claims.fortium_user_id, maxAge: 60 },
      });
      app = await make({ hook: false, mint, options: { extraCookies } });
      const { jar } = await signIn(app);
      const real = IdentityClient.prototype.validateIdToken;
      let validations = 0;
      jest.spyOn(IdentityClient.prototype, 'validateIdToken').mockImplementation(function (this: IdentityClient, ...args) {
        if (validations++) return Promise.reject(new Error('signing keys unavailable'));
        return real.apply(this, args);
      });
      const res = await refreshCall(jar);
      expect(res.status).toBe(200);
      expect(validations).toBe(1);
      // Express only: the Fastify plugin has no extraCookies.
      if (framework === 'Express') expect(lineFor(res, 'who')).toContain(USER);
    });
  });

  describe('OUTAGE late in the window', () => {
    it('a request just before the failure lapses gets a token with time to run', async () => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(61 * MIN);
      await get(jar);
      setTime(61 * MIN + 29);
      const late = store(jar, await get(jar));
      delete late.refresh_token;
      setTime(61 * MIN + 39);
      expect((await get(late)).status).toBe(200);
      expect(tokenCalls).toBe(1);
    });
  });

  describe('session_id', () => {
    const post = (jar: Jar) => app.request('POST', '/auth/refresh', cookieHeader(jar));

    it('is the same after sign-in, a re-check and a 30-second grace', async () => {
      const { jar } = await signIn(app);
      const id = claimsIn(jar).session_id;
      setTime(61 * MIN);
      const checked = store(jar, await get(jar));
      expect(claimsIn(checked).session_id).toBe(id);
      answer = rateLimited;
      setTime(3 * 3600);
      expect(claimsIn(store(checked, await get(checked))).session_id).toBe(id);
    });

    it('is kept by a /refresh with an expired session cookie', async () => {
      app = await make({ hook: false });
      const { jar } = await signIn(app);
      setTime(3 * 3600);
      const next = store(jar, await post(jar));
      expect(claimsIn(next).iat).toBe(T0s + 3 * 3600);
      expect(claimsIn(next).session_end).toBe(T0s + 3 * 3600 + 86400);
      expect(claimsIn(next).session_id).toBe(claimsIn(jar).session_id);
    });

    it('is the same on a /refresh with no session cookie, and new with another person’s', async () => {
      const { jar } = await signIn(app);
      const id = claimsIn(jar).session_id;

      const { auth_token: _dropped, ...without } = jar;
      const fresh = claimsIn(store(without, await post(without))).session_id;
      expect(fresh).toMatch(/^[0-9a-f-]{36}$/);
      expect(fresh).toBe(id);

      answer = confirms(OTHER);
      const mixed = { ...jar, refresh_token: app.sign('second-refresh') };
      const other = claimsIn(store(mixed, await post(mixed)));
      expect(other.fortiumUserId).toBe(OTHER);
      expect(other.session_id).not.toBe(id);
    });

    it('and session_end cannot be set by the authorize hook', async () => {
      const authorize = async () => ({ session_id: 'chosen', session_end: T0s + 10 * 86400 });
      app = await make({ options: { authorize } });
      const { jar } = await signIn(app);
      const check = (claims: Record<string, any>, end: number) => {
        expect(claims.session_id).not.toBe('chosen');
        expect(claims.session_end).toBe(end);
      };
      check(claimsIn(jar), T0s + 86400);
      setTime(61 * MIN);
      check(claimsIn(store(jar, await get(jar))), T0s + 86400);
      check(claimsIn(store(jar, await post(jar))), T0s + 61 * MIN + 86400);
    });

    it('recorded as signed out while a re-check is pending still refuses the new cookie', async () => {
      const { jar } = await signIn(app);
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      answer = async (init) => {
        await gate;
        return confirms()(init);
      };
      setTime(61 * MIN);
      const pending = get(jar);
      while (tokenCalls === 0) await new Promise((resolve) => setImmediate(resolve));
      signedOut.add(claimsIn(jar).session_id);
      release();
      const renewed = store(jar, await pending);

      expect(renewed.auth_token).not.toBe(jar.auth_token);
      expect(claimsIn(renewed).session_id).toBe(claimsIn(jar).session_id);
      expect((await get(renewed)).status).toBe(401);
    });
  });

  describe('REFUSAL-LOG', () => {
    const post = (jar: Jar) => app.request('POST', '/auth/refresh', cookieHeader(jar));
    const ours = () => logs.filter((line) => line.includes('session re-check')).map((line) => JSON.parse(line));
    const INFO = framework === 'Express' ? 'info' : 30;
    const WARN = framework === 'Express' ? 'warn' : 40;

    it.each([
      ['the hook', 61 * MIN, (jar: Jar) => get(jar), {}],
      ['/refresh', MIN, post, {}],
      ['/widget-token', 59 * MIN, (jar: Jar) => widget(jar), { audience: 'ideas-api' }],
    ])('a refusal seen by %s is logged once, with the user id', async (_name, at, ask, extra) => {
      const { jar } = await signIn(app);
      answer = refuses;
      setTime(at);
      logs = [];
      expect((await ask(jar)).status).toBe(401);
      await ask(jar);
      expect(ours()).toEqual([expect.objectContaining({ level: INFO, subjectUserId: USER, ...extra })]);
      expect(tokenCalls).toBe(1);
      expect(logs.join('')).not.toContain(REFRESH);
    });

    it.each([
      ['/refresh', post, {}],
      ['/widget-token', (jar: Jar) => widget(jar), { audience: 'ideas-api' }],
    ])('a failure seen by %s names the user', async (_name, ask, extra) => {
      const { jar } = await signIn(app);
      answer = rateLimited;
      setTime(59 * MIN);
      logs = [];
      expect((await ask(jar)).status).toBe(503);
      expect(ours()).toEqual([
        expect.objectContaining({ level: WARN, subjectUserId: USER, identityStatus: 429, ...extra }),
      ]);
    });

    it('a refusal on /refresh with no session cookie is logged without a user id', async () => {
      const { jar } = await signIn(app);
      answer = refuses;
      logs = [];
      expect((await post({ refresh_token: jar.refresh_token })).status).toBe(401);
      expect(ours()).toHaveLength(1);
      expect(ours()[0]).not.toHaveProperty('subjectUserId');
    });

    it('a refresh token that names someone else is logged with both ids', async () => {
      const { jar } = await signIn(app);
      answer = confirms(OTHER);
      setTime(61 * MIN);
      logs = [];
      expect((await get(jar)).status).toBe(401);
      expect(ours()).toEqual([
        expect.objectContaining({ level: INFO, subjectUserId: USER, refreshedUserId: OTHER }),
      ]);
    });
  });

  describe('CLEARING', () => {
    const attributes = (line: string) =>
      line
        .split('; ')
        .slice(1)
        .filter((part) => !/^(Max-Age|Expires)=/.test(part))
        .sort();

    it.each([
      ['POST /logout', 'POST', '/auth/logout', 4],
      ['GET /logout', 'GET', '/auth/logout', 4],
      ['GET /switch-account', 'GET', '/auth/switch-account', 6],
      ['a refused /refresh', 'POST', '/auth/refresh', 4],
      ['a /callback with no pending sign-in', 'GET', '/auth/callback?code=c&state=s', 5],
    ] as const)('%s clears each cookie with the attributes it was set with', async (_name, method, url, count) => {
      app = await make({ options: { cookieDomain: '.example.com', cookieSameSite: 'none' } });
      const { jar, callback } = await signIn(app);
      const expected = attributes(lineFor(callback, 'auth_token')!);
      expect(expected).toContain(framework === 'Express' ? 'SameSite=Lax' : 'SameSite=None');
      answer = refuses;
      const cleared = (await app.request(method, url, cookieHeader(jar))).setCookies.filter(isClear);
      expect(cleared).toHaveLength(count);
      for (const line of cleared) expect(attributes(line)).toEqual(expected);
    });
  });

  if (framework === 'Fastify') {
    describe('ONE-ANSWER', () => {
      // The first pass through the hook is the slow one, so a second answer would overtake it.
      let sends: number;
      const onSend = async () => {
        if (sends++ === 0) await new Promise((resolve) => setTimeout(resolve, 30));
      };
      const landing = (reply: Reply) => reply.location ?? reply.body;

      it.each([
        ['GET /login', 'GET', '/auth/login', 302, /^https:\/\/identity\.example\.com\//],
        ['GET /callback', 'GET', 'callback', 302, /^https:\/\/app\.test\/dashboard$/],
        ['a failed GET /callback', 'GET', 'failed', 302, /error=callback_failed$/],
        ['GET /me', 'GET', '/auth/me', 200, { user: { fortiumUserId: USER, email: EMAIL } }],
        ['POST /refresh', 'POST', '/auth/refresh', 200, { success: true }],
        ['POST /logout', 'POST', '/auth/logout', 200, { success: true, logoutUrl: expect.any(String) }],
        ['GET /logout', 'GET', '/auth/logout', 302, /session\/end/],
        ['GET /switch-account', 'GET', '/auth/switch-account', 302, /signout-and-retry/],
      ] as const)('%s answers once when an onSend hook is slow', async (_name, method, url, status, expected) => {
        sends = 1;
        app = await make({ onSend });
        const { jar } = await signIn(app);
        let target: string = url;
        let cookies = jar;
        if (url === 'callback' || url === 'failed') {
          const login = await app.request('GET', '/auth/login', cookieHeader(jar));
          cookies = store(jar, login);
          const state = /"state":"([^"]+)"/.exec(decodeURIComponent(cookies.oidc_state))![1];
          target = `/auth/callback?code=c&state=${state}`;
          if (url === 'failed') {
            jest.spyOn(IdentityClient.prototype, 'exchangeCode').mockRejectedValue(new Error('exchange failed'));
          }
        }
        logs = [];
        sends = 0;
        const res = await app.request(method, target, cookieHeader(cookies));
        // Let a second answer arrive, if there is one.
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(res.status).toBe(status);
        if (expected instanceof RegExp) expect(landing(res)).toMatch(expected);
        else expect(landing(res)).toEqual(expected);
        expect(sends).toBe(1);
        expect(logs.join('')).not.toContain('ERR_HTTP_HEADERS_SENT');
      });
    });
  }

  describe('LEAK', () => {
    it('no log line holds a token, a secret or a response body', async () => {
      const { jar } = await signIn(app);
      let at = 61 * MIN;
      for (const [name, fail] of OUTAGES) {
        if (name === 'timeout') continue;
        jwksDown = false;
        fail();
        setTime((at += 31));
        await get(jar);
        await app.request('POST', '/auth/refresh', cookieHeader(jar));
        // Not for the network error: its stubbed message carries the token to
        // test the hook, and /widget-token logs network messages as they are
        // (a real fetch error never quotes the request).
        if (name !== 'network error') await get(jar, '/auth/widget-token?audience=ideas-api');
      }
      jwksDown = false;
      answer = refuses;
      setTime((at += 31));
      await get(jar);

      const all = logs.join('\n');
      expect(all).toContain('session re-check');
      for (const secret of [REFRESH, ACCESS, CLIENT_SECRET, JWT_SECRET, BODY_MARKER, jwtIn(jar.auth_token)]) {
        expect(all).not.toContain(secret);
      }
      expect(all).not.toContain('grant request is invalid');
    });
  });
});

describe('refreshToken() errors', () => {
  const client = new IdentityClient({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
  afterEach(() => {
    global.fetch = realFetch;
  });

  it('carry the status and OAuth code, not the body', async () => {
    global.fetch = (async () =>
      json(400, { error: 'invalid_grant', error_description: BODY_MARKER })) as typeof fetch;
    const err = await client.refreshToken(REFRESH).catch((e) => e);
    expect(err).toBeInstanceOf(TokenEndpointError);
    expect(err).toMatchObject({ statusCode: 400, oauthError: 'invalid_grant' });
    expect(err.message).toBe('Token refresh failed: HTTP 400');
  });

  it('do not quote an unreadable answer', async () => {
    global.fetch = (async () => new Response(`${BODY_MARKER} not json`, { status: 200 })) as typeof fetch;
    const err = await client.refreshToken(REFRESH).catch((e) => e);
    expect(err.message).toBe('Token refresh failed: unreadable response');
  });
});

describe('createSessionRecheckCore called as in 1.9.0, with only `warn`', () => {
  afterEach(() => {
    global.fetch = realFetch;
  });

  it('answers a refusal, and reports a failure to `warn`', async () => {
    const core = createSessionRecheckCore({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      jwtSecret: JWT_SECRET,
      sessionIssuer: 'gateway',
    });
    const warned: unknown[] = [];
    const warn = (details: Record<string, unknown>) => void warned.push(details);
    global.fetch = (async () => json(400, { error: 'invalid_grant' })) as typeof fetch;
    expect(await core.refresh('one', warn)).toEqual({ kind: 'refused' });
    global.fetch = (async () => json(429, {})) as typeof fetch;
    expect(await core.refresh('two', warn)).toEqual({ kind: 'failed' });
    expect(warned).toEqual([expect.objectContaining({ identityStatus: 429 })]);
  });
});

describe('a hook that runs before the cookie parser', () => {
  const options = {
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    callbackUrl: 'https://app.test/auth/callback',
    frontendUrl: 'https://app.test',
    jwtSecret: JWT_SECRET,
    sessionIssuer: 'gateway',
  };

  it('Express: fails loudly', async () => {
    const next = jest.fn();
    await createExpressRecheck(options)({} as any, {} as any, next);
    expect(String(next.mock.calls[0][0])).toContain('mount cookie-parser before');
  });

  it('Fastify: fails loudly', async () => {
    await expect(createFastifyRecheck(options)({ cookies: null } as any, {} as any)).rejects.toThrow(
      'register @fastify/cookie',
    );
  });
});
