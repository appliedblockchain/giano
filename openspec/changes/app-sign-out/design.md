## Context

The Giano session is a bearer token in the wallet origin's storage. An application never sees it, and its page cannot reach
that storage: a frame on another site gets partitioned storage, and the wallet refuses to be framed. After a connect the popup
is closed, so nothing of the wallet runs when the application signs out.

Connection grants already name the user they were made for (`packages/wallet-kit/src/grants.ts`): a different user who signs in
has to approve the application again. This change does not touch them.

## Goals / Non-Goals

**Goals:** an application ends the Giano session on this browser, from its own sign-out or timeout, and learns whether it
worked.

**Non-Goals:** a session for each application; telling other applications that the session ended (OpenID Connect Front-Channel
and Back-Channel Logout); ending the session when the user closes the tab; ending it on other devices.

## Decisions

### D1. A handle sent in the background, not a popup or a redirect
OpenID Connect RP-Initiated Logout sends the browser to the provider and back. A popup or a redirect would need a user gesture
or make the application leave its page, so neither fits an inactivity timeout. The application instead holds a handle that
identifies the session, as `id_token_hint` does, and sends it to wallet-api. The redirect can be added later: it would also
end a session newer than the handle, and needs registered return addresses and a confirmation screen.

The standard says the provider SHOULD ask the user whether to sign out of it too, and MUST ask when the hint is missing or
belongs to another session. Here the user has just chosen to sign out, and the handle proves which session is meant. With an
unknown handle nothing is ended.

### D2. The endpoint follows RFC 7009
`POST /v1/sessions/revoke` takes a form with `token`, and answers `200` for a valid, unknown or used handle alike. A form POST
with no other header needs no CORS preflight, so with `keepalive` it still goes out while the page is being left. The handle is
the whole authority: there is no session, cookie or client authentication, and the route is rate-limited by IP address.

### D3. The handle is derived from the session token
`handle = base64url(SHA-256("giano:sign-out-handle:v1:" + token))`. wallet-api stores the hash of the handle on the session row.
The token has 256 random bits, so the handle cannot be guessed and does not give the token. Every connect of a session gives
the same handle, so there is no table of handles to limit or clean up, and one application's connect does not break
another's. A random handle for each connect would allow ending the session per application, which has no use here: the session
is shared.

### D4. The handle's hash is written when the wallet asks for it
The wallet calls `POST /v1/sessions/sign-out-handle` with its session. Writing the hash there, not at sign-in, also covers
sessions opened before the release, and an older wallet-api answers 404, so the application gets no handle instead of one that
does nothing.

### D5. Only a connected application gets it, and the user is not asked
The host requires the origin's connection grant. The handle gives an application the power to sign its own user out, which is a
nuisance at worst, so it does not deserve a screen.

### D6. The connector keeps the handle apart from its cached account
One key per wallet origin, because the providers of every chain share the session. It outlives `disconnect()`, so an application
that disconnects first can still sign out, and a failed `signOut()`, so it can be tried again.

The user can sign in again during a connect, also one that then fails, and in the management views, and the wallet announces
neither. So the connector marks the handle as in doubt when such a request reaches the wallet, and reads it again before it
closes the popup. A handle or "none" (an older wallet, or another user signed in) replaces the stored one. When the read has no
answer, because the user closed the window or wallet-api failed, the old handle stays, in doubt: `signOut()` still sends it,
which ends the session in the usual case, but does not confirm it. A later popup that reports an account settles the doubt. So
`getSignOutHandle()` rejects when wallet-api could not answer, instead of giving none.

### D7. `signOut()` never rejects, and says what it knows
The application is disconnected in every case, so a rejection would mislead, also when one of its own listeners throws. `ended`
is true only when wallet-api answered and the handle was not in doubt. A connect that is still finishing is rejected, so that it
does not connect the application again after its sign-out.

### D8. The demo runs on the workspace's connector only in development
The demo installs the published connector, so it cannot call `signOut()` before the release. `DEMO_SDK=workspace` makes the dev
server resolve the connector to the workspace's build. No source file changes, and a build ignores it. With an older connector
the section disables the control and says why. The demo's E2E test covers what works on the installed connector; the fixture
dApp's covers `signOut()`.

## Risks / Trade-offs

- **Signing out of one application signs the user out for all that share the wallet.** Documented. It is what protects a
  shared browser, and why `signOut()` is a separate call.
- **A script on the application's page can sign the user out.** It can already do worse there.
- **A session newer than the handle survives**, when the user signed in again with the application closed. Documented.
- **The wallet keeps the dead token until its next use.** wallet-api refuses it, and the connect screen then offers to sign in or
  to create an account. The host checks the token before that screen, also in a wallet without account selection, which costs
  such a wallet one request for each connect with a session.
- **A window closed by the user leaves `ended: false`** at the next sign-out, also when they did not sign in again there, until a
  later popup settles it. A false "ended" would be worse on a shared browser.
- **wagmi does not hear of `signOut()`**, because the wagmi connector relays no provider events. The application also calls
  wagmi's `disconnect`. Documented.

## Migration Plan

The migration adds a nullable column and an index, and nothing reads them before the release. Rolling back wallet-api leaves
both unused. Deploy wallet-api, then the wallet, then applications with the new connector; any other order works, with
`ended: false`.
