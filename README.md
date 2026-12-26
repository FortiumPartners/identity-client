# @fortium/identity-client

Shared OIDC client for Fortium Identity. Three packages:

- **`@fortium/identity-client`** — Core OIDC mechanics (framework-agnostic)
- **`@fortium/identity-client/fastify`** — Fastify plugin with auth routes + cookies
- **`@fortium/identity-client/express`** — Express plugin with auth routes + cookies
- **`@fortium/identity-client/admin`** — Typed admin client for Identity REST API (`/api/v1/*`)

## Installation

```json
{
  "@fortium/identity-client": "github:FortiumPartners/identity-client"
}
```

Pin to a specific commit to avoid CDN caching issues:

```json
{
  "@fortium/identity-client": "https://github.com/FortiumPartners/identity-client/tarball/<commit-sha>"
}
```

## Express Plugin Usage

```javascript
import { createIdentityRouter } from '@fortium/identity-client/express';
import cookieParser from 'cookie-parser';

app.use(cookieParser(JWT_SECRET)); // Required — cookies are signed

const authRouter = createIdentityRouter({
  issuer: 'https://identity.fortiumsoftware.com',
  clientId: 'my-app',
  clientSecret: process.env.OIDC_CLIENT_SECRET,
  callbackUrl: 'https://app.example.com/auth/callback',
  frontendUrl: 'https://app.example.com',
  jwtSecret: JWT_SECRET,
  sessionIssuer: 'my-app',

  authorize: async (claims) => {
    // Check authorization, return extra session data
    return { role: 'admin', name: claims.name };
  },

  getMe: async (session) => {
    // Build /auth/me response
    return { user: { id: session.fortiumUserId, email: session.email } };
  },
});

app.use('/auth', authRouter);
```

### requireAuth middleware (Express)

```javascript
import { requireAuth } from '@fortium/identity-client/express';

const auth = requireAuth({ jwtSecret: JWT_SECRET, issuer: 'my-app' });

app.get('/api/protected', auth, (req, res) => {
  const user = req.user; // { fortiumUserId, email, ...extra }
  res.json({ user });
});
```

## Fastify Plugin Usage

```typescript
import { identityPlugin } from '@fortium/identity-client/fastify';

await app.register(identityPlugin, {
  issuer: config.IDENTITY_ISSUER,
  clientId: config.IDENTITY_CLIENT_ID,
  clientSecret: config.IDENTITY_CLIENT_SECRET,
  callbackUrl: config.IDENTITY_CALLBACK_URL,
  frontendUrl: config.FRONTEND_URL,
  jwtSecret: config.JWT_SECRET,
  sessionIssuer: 'my-app',

  authorize: async (claims) => {
    return { role: 'admin' };
  },

  getMe: async (session) => {
    return { user: { id: session.fortiumUserId, email: session.email } };
  },
});
```

### requireAuth middleware (Fastify)

```typescript
import { requireAuth } from '@fortium/identity-client/fastify';

const auth = requireAuth({ jwtSecret: config.JWT_SECRET, issuer: 'my-app' });

app.get('/api/protected', { preHandler: [auth] }, async (request, reply) => {
  const user = request.user!; // { fortiumUserId, email, ...extra }
});
```

### Per-request landing path (Fastify, since 1.3.0)

`GET /auth/login?returnTo=/some/path` makes that login's `/auth/callback` redirect to `frontendUrl + returnTo` instead of `postLoginPath`. Only a relative path is accepted: exactly one leading `/`, printable ASCII (percent-encode anything else), no `:` before the query string, at most 256 characters and at most 384 bytes once cookie-encoded, and the percent-decoded form must still start with a single `/`. Anything else is dropped and the callback falls back to `postLoginPath`. The path is stored with that attempt's pending OIDC state, so overlapping logins each land on their own.

### Pre-filling the sign-in email: `login_hint` (both plugins, since 1.5.0)

`GET /auth/login?login_hint=ada%40example.com` forwards `login_hint=ada@example.com` to Identity's authorize endpoint, so Identity's sign-in can pre-fill that address (an invitation link, say). The hint must be a string with no control characters that is 1 to 254 characters once trimmed, and it is forwarded trimmed. Anything else is dropped with a debug log and the login proceeds without it. The plugin never logs the value or stores it in a cookie. `returnTo`, `prompt`, state, nonce and PKCE are unaffected.

To keep an email address out of the URL (and out of access logs), derive it server-side with `resolveLoginHint`:

```typescript
await app.register(identityPlugin, {
  // ...
  resolveLoginHint: async (request) => {
    const raw = request.cookies.invite_email;
    const unsigned = raw ? request.unsignCookie(raw) : null;
    return unsigned?.valid ? unsigned.value ?? undefined : undefined;
  },
});
```

The resolver is called only when the query carries no valid `login_hint`; a valid query hint wins. Its result is validated the same way. If it throws or rejects, the plugin logs a warning and the login proceeds without a hint. The Express option has the same shape and receives the Express `Request`.

## Routes (both plugins)

Both plugins register the same routes:

| Route | Method | Description |
|---|---|---|
| `/login` | GET | Redirect to Identity for OIDC login. Optional `?login_hint=<address>` and `?prompt=`; Fastify also takes `?returnTo=/path` (see above) |
| `/callback` | GET | Handle OIDC callback, set session cookies |
| `/me` | GET | Return current user from session |
| `/refresh` | POST | Exchange refresh token for new tokens |
| `/widget-token` | GET | RFC 8693 token exchange — mint a narrow-audience JWT for a downstream service (since 1.1.0) |
| `/logout` | POST | Clear cookies, return `{ logoutUrl }` |
| `/logout` | GET | Clear cookies, redirect to Identity logout |

Mount at `/auth` to get `/auth/login`, `/auth/callback`, etc.

### When Identity refuses the login: `/login?error=<code>` (since 1.6.0)

If Identity redirects to `/callback` with an OAuth error instead of a code (a user with no entitlement gets `access_denied`), the plugin redirects to `<frontendUrl>/login?error=<code>`. The code is forwarded when it is a registered RFC 6749 section 4.1.2.1 or OIDC Core section 3.1.2.6 code (`access_denied`, `login_required`, `consent_required`, `interaction_required`, `server_error` and the rest) and the returned `state` matches a login this browser started. Any other value maps to `invalid_callback`. `error_description` and `error_uri` are never put in the URL.

Your `/login` page must render `error=access_denied` as a refusal and must not start a new login because of it: restarting the login sends the browser back to Identity, which refuses again, in a loop.

### After a failed callback, `/login` refuses for 30 seconds (since 1.7.0)

When `/callback` ends in an error, the plugin sets a signed, httpOnly `login_guard` cookie. Every failed callback arms it: a forwarded OAuth error, `invalid_callback`, `state_missing`, `state_mismatch`, `not_authorized` (your `authorize` hook rejected the user) and `callback_failed` (the token exchange or anything else threw). The cookie stores only a registered OAuth code or one of those fixed names, never the hook's reason or the user's email. The redirect your app receives for each is unchanged. While it is fresh, `GET /login` does not start an authorization request and does not redirect. It answers with a small page of its own (status 200, no script, no style, no external resource) that shows the error code and one "Try again" link to `/login?prompt=select_account` (`prompt=login` before 1.8.1). No redirect leaves that response, so a redirect loop ends there whatever your own `/login` does. The first failed callback still redirects to `<frontendUrl>/login?error=<code>` as above, so an app that handles the error never shows the plugin's page. Set `loginGuardSeconds` to change the window (default 30, `0` turns the guard off).

A `/login` request with `prompt=login` or `prompt=select_account` is an explicit user action: it goes through and clears the guard, as does a successful callback. A "Sign in again" button on your error page that links to a plain `/auth/login` shows the plugin's page for up to 30 seconds after a failure, so point it at `/auth/login?prompt=select_account`, which lets the person choose an account. `prompt=login` asks Identity for a fresh sign-in, so keep it for a step that wants one. It is a request, not proof: your server must check that the sign-in is recent.

The silent check is the exception. `login_required`, `interaction_required`, `consent_required` and `account_selection_required` are the expected answers to `/login?prompt=none` (OIDC Core section 3.1.2.6), and the next step is an interactive request. After one of those, only another `prompt=none` is refused; any other `/login` goes through and clears the guard. After every other error, all requests except `prompt=login` and `prompt=select_account` are refused.

### `/widget-token` — RFC 8693 token exchange

```http
GET /auth/widget-token?audience=ideas-api
Cookie: auth_token=<signed session>

→ 200 { "accessToken": "<jwt>", "expiresIn": 300, "tokenType": "Bearer", "audience": "ideas-api" }
```

Requires Identity-side admin configuration on the calling app's `oidc_clients` row: `urn:ietf:params:oauth:grant-type:token-exchange` in `grant_types` AND the requested audience listed in `allowed_exchange_audiences`. See Identity repo's `docs/WIDGET_TOKEN_EXCHANGE.md` for the full contract.

The exchange's `subject_token` is the user's own Identity access token (since 1.4.0, Identity #63), read from the `identity_access_token` cookie. The route refreshes server-side only when that token is missing or expired, and writes back the rotated refresh token. Concurrent refreshes of one refresh token share a single call within one process only; an app running more than one instance needs sticky sessions, or accepts that two instances refreshing at once can revoke the grant.

Errors are forwarded as OAuth-compliant JSON (`{ error, error_description }`): `400 invalid_target` if the audience isn't allowlisted, `401` if no/invalid session or no usable access token after a refresh attempt (re-authenticate), `503 service_unavailable` if Identity is unreachable or the refresh got a `429` or `5xx`.

## Hourly session re-check (both plugins, since 1.9.0)

With the re-check, an app stops honouring a person within an hour of Identity suspending them or ending their sign-in. A session token lasts one hour, and a middleware asks Identity, with the refresh token, before renewing it. The session as a whole lasts no longer than before (`sessionExpiresIn`, at most 24 hours).

### Without it

Nothing changes on a version bump: session tokens are minted as before, with no new claims, and last `sessionExpiresIn` (default 24 hours). A suspension or sign-out in Identity is not seen until the token expires or the app calls `/auth/refresh`.

### Adopting it, in order

1. **Find every place the session is read.** The re-check renews the session cookie only. A token sent as `Authorization: Bearer` is never renewed, so it stops working within an hour. Another service that reads the same cookie cannot renew it either.
2. **Create it from the plugin's own options**, so cookie names and attributes match:

   ```typescript
   const recheck = createSessionRecheck(identityOptions);
   ```

3. **Install it on the app itself**, after the cookie parser and before anything that reads the session.

   ```typescript
   // Express
   import { createIdentityRouter, createSessionRecheck } from '@fortium/identity-client/express';

   app.use(cookieParser(JWT_SECRET));
   app.use(recheck);

   // Fastify: on the ROOT instance, not inside the /auth scope
   import { identityPlugin, createSessionRecheck } from '@fortium/identity-client/fastify';

   await app.register(fastifyCookie, { secret: COOKIE_SECRET }); // await it
   app.addHook('onRequest', recheck);
   ```

4. **Pass it to the plugin, in the same release.** This is what turns on the one-hour token. Without step 3, step 4 signs people out every hour.

   ```typescript
   createIdentityRouter({ ...identityOptions, sessionRecheck: recheck });                 // Express
   await instance.register(identityPlugin, { ...identityOptions, sessionRecheck: recheck }); // Fastify
   ```

Your own checks need no change: `verifySessionToken` works as before, and the renewed token is already in `req.signedCookies` (Express) or `request.cookies` (Fastify) by the time your code runs.

A token issued before adoption keeps its own expiry, `sessionExpiresIn` after sign-in (24 hours by default). It is re-checked once it is an hour old, but someone who also drops the refresh cookie can use it until it expires. That ends when the last such token expires.

### What the re-check does

| Identity's answer | Result |
|---|---|
| Confirms the person | New one-hour token, same `session_end` and `session_id` |
| `400 invalid_grant`, or names someone else | Auth cookies cleared; the app sees a signed-out person |
| Cannot be asked (network, timeout after 5 seconds, `429`, `5xx`, other `4xx`, signing keys or ID token) | Kept signed in, never past `session_end`, with a token that runs 40 seconds from the failure; one warning is logged |

A person stays signed in through an Identity outage until `session_end`. In each process the re-check asks at most once per refresh token per 30 seconds, and remembers a refusal for an hour. `/auth/refresh` shares that memory, so a remembered refusal or failure is answered without asking. It does ask again after a confirmation, because it needs fresh tokens and runs `authorize`. The renewal inside `/auth/widget-token` shares the memory the same way.

**Sign-out.** `/logout`, `/switch-account`, a refusal by the re-check, and a refusal or `authorize` error in `/auth/refresh` mark the session as ended, so a request that was already under way cannot sign the browser in again. It does not reach a session token sent as `Authorization: Bearer`, which works until it expires: within an hour, or `sessionExpiresIn` for one issued before adoption. That memory is per process: **an app running more than one instance needs its own signed-out list on `session_id`** (check it where the app reads the session, on every request).

### Things to know

- **The `authorize` hook does not run on a re-check.** It runs at sign-in and on `/auth/refresh`.
- **Claims.** Tokens gain `session_end` and `session_id`. Neither `authorize` nor anything else you return can set them. Do not re-sign a session with `createSessionToken`: the copy gets a new expiry but keeps the old `session_end`, and is no longer re-checked after it.
- **Signed-out lists.** `session_id` names one sign-in and is the same in every copy of its session, across re-checks and `/auth/refresh`, with or without the session cookie. It is derived from a hash of the refresh token, which Identity does not rotate during a sign-in. A sign-in with no refresh token gets a random one.
- **`beforeRecheck(req, session, token)`** (option of `createSessionRecheck`) is called when a session is due, with the session and token as they arrived. Returning `false` leaves the request unchanged, so an expired token stays expired.
- **Logs.** When Identity refuses a sign-in, that is one `info` line; when it could not be asked, one `warn` line. Each has the session's user id when it is known. A remembered answer is not logged again.
- **Rate limits.** Every re-check is a token request to Identity.

### `POST /auth/refresh` errors (changed in 1.9.0, with or without the re-check)

`400 invalid_grant` from Identity, or an `authorize` hook error, clears the cookies and answers `401 REFRESH_FAILED`. Anything else that stops Identity being asked (network, `429`, `5xx`, signing keys) keeps the cookies and answers `503 IDENTITY_UNAVAILABLE` with `Retry-After: 30`. A frontend should retry a 503 rather than send the person to sign in.

## Cookies

Both plugins set the same signed httpOnly cookies:

| Cookie | Contents | Max Age |
|--------|----------|---------|
| `auth_token` | Session JWT (HS256) | 24 hours; with `sessionRecheck`, until `session_end` |
| `id_token` | Raw OIDC ID token | 24 hours |
| `refresh_token` | OIDC refresh token | 7 days |
| `identity_access_token` | The user's Identity access token and its expiry, used as the `/widget-token` subject (since 1.4.0) | The token's `expires_in` |

All cookies are signed, httpOnly, sameSite=lax, secure in production.

## Plugin Options

| Option | Required | Description |
|--------|----------|-------------|
| `issuer` | Yes | Identity issuer URL |
| `clientId` | Yes | OIDC client ID |
| `clientSecret` | Yes | OIDC client secret |
| `tokenEndpointAuthMethod` | No | `'client_secret_basic'` (default) or `'client_secret_post'`. How the client authenticates to `/oidc/token`; see [Token endpoint authentication](#token-endpoint-authentication) |
| `callbackUrl` | Yes | Full callback URL |
| `frontendUrl` | Yes | Frontend URL for redirects |
| `jwtSecret` | Yes | Secret for session JWTs and cookie signing |
| `sessionIssuer` | Yes | Issuer name for session JWTs |
| `sessionExpiresIn` | No | Session JWT expiry (default: `'24h'`) |
| `cookiePrefix` | No | Prefix for cookie names |
| `postLoginPath` | No | Redirect path after login (default: `/dashboard`); Fastify callers can override per request with `?returnTo=` |
| `postLogoutPath` | No | Redirect path after logout (default: `/login`) |
| `sessionRecheck` | No | The middleware from `createSessionRecheck()`; turns on the one-hour token (since 1.9.0, see [above](#hourly-session-re-check-both-plugins-since-190)) |
| `authorize` | No | Hook called after OIDC auth — check permissions, return extra session data |
| `getMe` | No | Hook to build `/me` response |
| `extraCookies` | No | Express only — set additional cookies from tokens (e.g., access token for backend forwarding) |
| `resolveLoginHint` | No | `(request) => string \| undefined \| Promise<string \| undefined>`. Supplies `login_hint` when the `/login` query has no valid one (since 1.5.0, see above) |

## Token endpoint authentication

The SDK authenticates to Identity's `/oidc/token` with HTTP Basic (`client_secret_basic`) on every call it makes: the code exchange, the refresh and the RFC 8693 token exchange behind `/widget-token`. [RFC 6749 section 2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1) requires servers to support Basic and says credentials in the request body are not recommended; OAuth 2.1 says the same.

The header is `Basic base64(urlencode(client_id) + ':' + urlencode(client_secret))`, each part form-urlencoded as the RFC specifies, so a secret containing `:`, `+`, `/`, `%` or a space is sent correctly. The body carries neither `client_id` nor `client_secret`.

An app whose Identity registration still says `client_secret_post` can keep matching it until the registration moves:

```typescript
new IdentityClient({ issuer, clientId, clientSecret, tokenEndpointAuthMethod: 'client_secret_post' });

// or on a plugin
await app.register(identityPlugin, { ...opts, tokenEndpointAuthMethod: 'client_secret_post' });
```

Identity accepts Basic for every secret client today, whichever method the client is registered with, so the default works without a registration change. Once Identity enforces the registered method per client (identity#180), a client registered `client_secret_post` must set this option or move its registration to `client_secret_basic`. An unknown value throws a `TypeError` at construction.

## Core Package Usage

For frameworks without a plugin, use the core package directly:

```typescript
import { IdentityClient, createSessionToken, verifySessionToken } from '@fortium/identity-client';

const client = new IdentityClient({
  issuer: 'https://identity.fortiumsoftware.com',
  clientId: 'my-client-id',
  clientSecret: 'my-client-secret',
});

// Generate auth URL
const { url, state } = await client.generateAuthorizationUrl('https://app.example.com/callback');

// Optionally with an OIDC login_hint and prompt (since 1.5.0). Invalid values are dropped.
const withHint = await client.generateAuthorizationUrl('https://app.example.com/callback', {
  loginHint: 'ada@example.com',
  prompt: 'login',
});

// Exchange code for tokens
const { claims, idToken, refreshToken } = await client.exchangeCode(code, state);

// Create session JWT
const token = await createSessionToken(
  { fortiumUserId: claims.fortium_user_id, email: claims.email },
  { jwtSecret: 'secret', issuer: 'my-app' }
);

// Verify session JWT
const session = await verifySessionToken(token, { jwtSecret: 'secret', issuer: 'my-app' });
```

## Development

```bash
npm install --ignore-scripts
npm run build    # Builds core, fastify, and express packages
```

## Packages

```
packages/
├── core/       — IdentityClient, session JWT utilities, types
├── fastify/    — Fastify plugin (identityPlugin, requireAuth)
├── express/    — Express plugin (createIdentityRouter, requireAuth)
└── admin/      — Typed admin client for Identity REST management API
```
