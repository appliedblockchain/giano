## Context

`eth_requestAccounts` opens the connect screen. The wallet-kit host decides what the screen offers (`connectOfferFor`),
replaces the application's params with the user's choice, and runs the provider. With a session, the screen offered two
actions: continue, or use another passkey. The provider and the wallet-api injection let the session win over the choice to
create an account, so a third action would not have worked.

**What happens when a new user presses "Continue" during a sign-up.** The ticket asks to check this first, because it was
never tested. The connect runs a passkey prompt for the session's credential. On a shared computer that person's passkey is
often available, and the device's unlock is enough to use it. The application then gets the other user's address, with no
sign that the user is new. `connect-choice.spec.ts` now covers it. Giano cannot prevent it: it does not know who is in front
of the screen. The application must refuse an address that belongs to another of its users. What Giano can do is make the
wrong choice unlikely, which is this change.

## Goals / Non-Goals

**Goals:** the user sees whose account is signed in; a new user can create an account anywhere; an application can say what
it expects; the user hears about a wrong account before the application does.

**Non-Goals:** ending the wallet's session when the user logs out of the application; remembering several accounts on a
device; any guarantee about which account a connect gives.

## Decisions

### D1. The hints guide, and never decide
The host turns `loginHint` and `prompt` into an order, an emphasis and messages. No action is hidden, disabled or run
because of them. An application must not be able to choose how a user signs in, and a hint that decided would invite
applications to trust it as a check. The host still replaces the application's params before it calls the provider.

### D2. The names and values are OpenID Connect's
`loginHint` and `prompt: create | select_account` are known from `login_hint` and `prompt`. Other OIDC values (`none`,
`login`, `consent`) are not accepted: they have no meaning here yet, and are ignored as any invalid value.

### D3. The hint is the wallet's address
It is what an application has on record and what a connect returns, so both sides can compare it. An email would mean that
Giano learns or stores it, which `passkey-sign-in` forbids. Letter case is not compared, and a wrong checksum is accepted.

### D4. `prompt=create` drops the hint
A new account can never be the expected one. With both, every sign-up would end in the mismatch screen.

### D5. An opt-in option of the host
A wallet with its own UI that does not know the `account-mismatch` request would never answer it, and the connect would wait
forever. So `accountSelection` is off by default, like `appPasskeyNames`. Without it, the offers and the params are handled as
before.

### D6. The mismatch is checked before the grant
The host compares the account right after the provider answers, before it records the application's grant and before the
screen for a new passkey. A user who cancels leaves nothing connected. The provider emits `accountsChanged` as it signs in, so
the host holds that event back until the user has answered. The wallet's own session does change: the user did sign in with
that passkey.

"Continue with this account" stays available on the mismatch screen, because of D1. The screen is not shown to a user who
continues with the account that the connect screen already called a different one: they have just decided.

### D7. Reading who is signed in never blocks a connect
The host reads `/v1/me` and the passkey list together, for at most five seconds. If the list fails, the screen shows the
address alone. If the account cannot be read, the screen says so and still offers to continue. If wallet-api refuses the
session, the connect is treated as one without a session: the old screen offered to continue a session that no longer existed.

### D8. Creating with a session replaces it
`connectChoice: "new"`, given with the connect, skips the session. The new account is registered under a fresh external user
id, and only a successful registration replaces the session. A cancelled prompt changes nothing. The older
`setConnectChoice("new")`, shared by every call on the injection, still gives way to a session: a silent restore under it would
otherwise lose the account.

### D9. `select_account` emphasises nothing
With a session it shows the same actions under "Choose an account", with equal weight. Without a session there is no account to
choose between, so the screen is the usual one.

## Risks / Trade-offs

- **An application treats the hint as a check** → the guide, the README and the option's description say to check the
  returned address, with code.
- **One more action on the screen** → it comes last and is not emphasised unless the application asks for it.
- **A connect with a session waits for two reads** → they run together and have a deadline.
- **The screen shows another person's passkey name to whoever uses the computer** → Manage already shows it to them, and
  naming the account is what stops them from taking it for theirs. Giano shows no email.

## Migration Plan

No data changes. The wallet and the packages can be released in any order: an old wallet ignores the new params, and a new
wallet treats an old connector as one that sends nothing.
