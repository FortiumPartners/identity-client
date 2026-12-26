# Hourly re-check with Identity (FortiumPartners/identity#342, REQ-014 and REQ-018)

When Identity suspends a person or ends their sign-in, an app on this library stops honouring them within an hour, including a person who edits their own cookies.

## What changes from the TRD, and why

TRD-019 caps the session token at one hour for everyone, and TRD-020 renews it inside the library's `requireAuth`. Most apps verify the token in their own code and never call `requireAuth`, so a version bump alone would sign their people out every hour. The cap stays (AC-014-6), but it arrives when an app adopts the renewal, and the renewal runs before any app code.

## API

```ts
const recheck = createSessionRecheck(identityOptions);              // express or fastify
app.use(recheck);                                                    // Express: after cookieParser, before anything that reads the session
app.addHook('onRequest', recheck);                                   // Fastify: on the ROOT instance, after @fastify/cookie
createIdentityRouter({ ...identityOptions, sessionRecheck: recheck }) // turns on the one-hour token
```

- `identityOptions` is the plugin's own options object. Cookie names and attributes come from one shared helper that the plugin uses too, so `cookiePrefix`, `cookieDomain` and Fastify's `cookieSameSite` cannot drift.
- Without `sessionRecheck`, tokens are minted exactly as today. A version bump changes no session.
- `beforeRecheck(req, session, token)`, optional, on `createSessionRecheck`: it sees the session and token as they arrived. Returning false means "do not renew": the request goes on unchanged, so an expired token stays expired. An app's own signed-out or disabled list goes here.

## Token

With `sessionRecheck` set, a session token carries `iat` (the last time Identity confirmed the person), `exp` = the earlier of `iat` + 3600 and the session end, and a new claim `session_end` (sign-in, or a `POST /refresh`, plus `sessionExpiresIn`, at most 24 hours). The session cookie's max age runs to `session_end`, so the expired token still reaches the hook.

It also carries `session_id`, a UUID that names one sign-in (derived from a hash of its refresh token, or random when Identity gave none), so an app can keep a signed-out list:

- The callback mints it, only when `sessionRecheck` is set. Without it, tokens are minted exactly as today.
- A re-check keeps it, in the confirmed and the 30-second case. A token from before adoption gets one at its first re-check.
- Neither the `authorize` hook's data nor anything else the app supplies can override `session_id` or `session_end`.
- `beforeRecheck` sees it on the session argument.

## What the hook does

1. Read the signed session cookie. Missing, badly signed or not a token of ours: do nothing. An `Authorization` header is never read or changed. A `session_id` marked as ended (see Sign-out) is treated as refused (step 7), on every request, before anything below.
2. Token still valid and `iat` under an hour old: do nothing.
3. Past `session_end`: do nothing; the app's own check refuses the expired token. A token from before adoption has no `session_end`; its `exp` stands in, and it is re-checked once its `iat` is an hour old.
4. No refresh cookie: do nothing. The token has expired, so the app refuses it.
5. Ask Identity with the refresh token (5 second timeout). Checking the ID token it returns fetches Identity's signing keys when they are not cached, and `jose` gives up on that after 5 seconds of its own, so a request normally waits 10 seconds at most. Requests in one process that hold the same refresh token share the call AND its outcome: a refusal is remembered for an hour, a failure for 30 seconds. The memory is bounded and keyed on a hash of the token. After the call, the sign-out marks are checked again, and a session that ended while it was pending is treated as refused.
6. **Confirmed** (an ID token that validates and names the session's `fortiumUserId`): re-sign the same payload with a new `iat` and `exp` and the same `session_end`. Set the session cookie, the library's access token cookie and, if one came back, the refresh token. Swap the new token into the request so app code reads it: plain in `req.signedCookies` (Express), signed in `request.cookies` (Fastify).
7. **Refused** (400 `invalid_grant`, or a valid ID token naming someone else): clear every auth cookie and remove the session from the request. The app sees a signed-out person.
8. **Could not ask** (network error, timeout, 429, 5xx, other 4xx, signing keys unavailable, an ID token missing or invalid): keep honouring the person, never past `session_end`. Re-sign the same payload with the ORIGINAL `iat` and `exp` = the time of the failure + 40 seconds: the failure is remembered for 30, and the token lives at least 10 seconds past that, so a request late in the window does not get a token about to expire. Log one warning, never an error, with no token in it.

## Why it cannot be skipped

| Move by the person | Result |
|---|---|
| Delete the refresh cookie | The token expires within the hour and cannot be renewed |
| Send the token as `Authorization: Bearer` | Same token, same hour |
| Send many requests to force a 429 | One call per refresh token per 30 seconds in each process; a refusal sticks for an hour |
| Replay a token issued during a failure | It lasts 40 seconds at most |
| Replay the token from before the refusal | It expires within its hour |

Limit: a token minted before the app adopts this has up to 24 hours left and could be used by someone who also drops the refresh cookie. That ends one day after adoption.

## Sign-out

A request that is already under way when the person signs out must not sign the browser in again.

- With `sessionRecheck` set, `POST /logout`, `GET /logout`, `GET /switch-account`, a refusal in `/refresh` and an `authorize` hook error in `/refresh` mark the session as ended in the shared memory: by `session_id` for 8 days, a day longer than the refresh cookie lasts, because a late response can bring that cookie back (a token from before adoption that runs longer is marked until its `exp`), and by refresh token hash as a remembered refusal (an hour). The id is read from a session cookie with a valid signature, expired or not. A token from before adoption has none, so it is also marked by a hash of the token itself. A refusal by the hook marks the `session_id` too, because it drops the cookies before a sign-out route can read them.
- Every copy of a session carries the same `session_id`, and it can be worked out from either cookie, so a sign-out that arrives with only one of them covers them all.
- Limit (https://github.com/FortiumPartners/identity-client/issues/44): that needs both cookies to come from one sign-in made after adoption. With a token from before adoption, or cookies left from two sign-ins of the same person, a sign-out covers what its own cookies name. A browser sends both cookies, so its own sign-out covers both.
- A sign-out does not reach a session token sent as `Authorization: Bearer`: it works until its `exp`, at most an hour (`sessionExpiresIn` for one from before adoption).
- The hook checks the ids of both cookies on every request, and again after the token call. `/refresh` and `/widget-token` check after their own calls, before they set cookies.
- A full memory drops confirmations and failures before it drops a sign-out. It holds 10,000 entries and a sign-out stays for 8 days, so it fills at about 1,250 sign-outs a day in one process.
- The memory is per process. An app running more than one instance needs its own signed-out list on `session_id` for this case.

## Choices

- **The authorize hook does not run on a re-check.** Apps use it to write rows and call other services, and its data is about the sign-in. The re-check asks one question: does Identity still stand behind this sign-in?
- **A session never lasts longer than today.** `session_end` does not move on a re-check.
- **`verifySessionToken` keeps its signature.** Apps call it directly. Telling expired from invalid is a new function.

## `POST /refresh` (TRD-017, TRD-018), same release

`refreshToken()` throws a `TokenEndpointError` with `statusCode` and `oauthError`; its message no longer holds the response body. 400 `invalid_grant`, or an `authorize` hook error as today, clears the cookies and answers 401 `REFRESH_FAILED`. A network error, 429, 5xx or signing-key failure keeps the cookies and answers 503 with `Retry-After`.

With `sessionRecheck` set, `POST /refresh` uses the re-check's outcome memory, so repeating it after a failure or a refusal does not repeat the call to Identity. It still makes one token call each time Identity confirms.

- A remembered refusal answers 401 `REFRESH_FAILED` and clears the cookies, with no call to Identity.
- A remembered failure under 30 seconds old answers 503 with `Retry-After`, with no call.
- A refusal or failure that `/refresh` gets itself is written to the same memory, and a pending call is shared both ways.
- A remembered confirmation is not reused: `/refresh` needs fresh tokens and runs the `authorize` hook. A hook error ends the session (see Sign-out).

The renewal inside `/widget-token` uses the same memory: a remembered refusal answers its 401 and a remembered failure its 503, with no call, and it writes its own. The token exchange call is unchanged (identity#760).

`/refresh` validates the ID token once; `extraCookies` gets those claims, so a signing-key failure afterwards signs nobody out.

Without `sessionRecheck`, `/refresh` behaves as described above.

`POST /refresh` keeps `session_id` when the request carries a session cookie with a valid signature, expired or not, for the same `fortiumUserId` that the refreshed ID token names. Otherwise it derives the id from the refresh token.

## Needed in Identity before the first app adopts

- Identity must not rotate the refresh token of a client with a secret while its grant lasts, so that calls from several processes are safe, and because `session_id` is derived from that token. It does not today.
- "refresh token not found" on a renewal must not log at error level. It becomes the normal answer after a suspension or sign-out.
- The token endpoint's rate limit needs room for the re-checks.

## Not in this change

- Revoking the refresh token at sign-out: next version. Until then a copy of a refresh token still works at `/refresh` after a sign-out, in a process that did not see the sign-out, or once the 8 days are over. The session it gives carries the same `session_id`, so an app's signed-out list refuses it. The refresh cookie's format does not change: apps read it themselves.
- Cookies an app sets through `extraCookies`: a re-check does not renew them.
- A person idle for more than 24 hours signs in again, as today.
- A second service that reads the same cookie: it must add the hook too, or accept that it cannot renew the token.

## Tests, each shown failing with its rule removed, in both frameworks

| Class | Test |
|---|---|
| BYPASS | Every row of the table above. |
| AUTHZ | `invalid_grant` ends the session in the same request for app code that verifies the token itself. An ID token naming another user does the same. A tampered cookie causes no call. |
| LOGIC | At 59 minutes no call, at 61 one call. An extra claim such as `authTime` survives. `session_end` does not move. With no hook, a 23-hour-old session still works and tokens are minted as today. |
| OUTAGE | Network error, timeout, 429, 503, 401 `invalid_client` and a signing-key failure each keep the person signed in; no second call within 30 seconds; the next one decides; nothing is honoured past `session_end`. |
| RACE | Ten simultaneous requests make one token call and see one outcome. |
| SHAPE | Fastify plugin in an encapsulated `/auth` scope with the hook at the root; Express router mounted after the app reads the session; a prefix, a domain and `SameSite=None`, with `Set-Cookie` attributes equal to the callback's. |
| LEAK | No log line or thrown message holds a token, a secret or the response body. |
| REFRESH-MEMORY | 50 `/refresh` calls with a failing Identity make one call. A refusal seen by `/refresh` makes the next re-check refuse with no call, and the reverse. A confirmation is not reused by `/refresh`. |
| ID-STABLE | `session_id` is the same after sign-in, a re-check, and a `/refresh` with an expired session cookie or none. |
| ID-NEW | `/refresh` with another person's session cookie gives the refresh token's own `session_id`. |
| MATRIX | Every session (from a sign-in, from before adoption, from a `/refresh` with no session cookie), every late response (re-check, `/refresh` with and without the session cookie, `/widget-token`) and every sign-out (both cookies, either one) ends signed out, at once, two hours later and six days later. |
| ID-RESERVED | An `authorize` hook returning `session_id` or `session_end` changes neither. |
| SIGN-OUT | Sign-out while the token call is pending, and after the re-check but before a slow handler answers: the next request with the resurrected cookies is refused. The same for switch-account, and a second person can sign in. An `authorize` error in `/refresh` holds against a remembered confirmation. `/refresh` and `/widget-token` pending at sign-out set nothing. A full memory keeps sign-outs. |
| WIDGET-MEMORY | 20 `/widget-token` calls with a failing Identity make one call. A remembered refusal or failure answers with no call, and its own refusal is seen by the next re-check. |
| VALIDATE-ONCE | `/refresh` with a signing-key failure after the first validation keeps the cookies. |
| GRACE-MARGIN | A token issued at second 29 of the failure window still works 10 seconds later. |
| ID-OVERLAP | A re-check starts, the app records that `session_id` as signed out while the token call is pending, the call finishes and a new cookie is issued. The next request with the new cookie carries the same id, so app code checking its list refuses it. |
