# Design

## Context

- `passkeyName(brand, walletAddress?)` in `packages/wallet-kit/src/passkey-on-device.ts` builds every name. Its callers are
  `runtimes.ts` (first passkey and rename) and `management/controller.ts` (add on this device, claim, invite).
- The provider in `packages/wallet-core/src/provider.ts` reads the name from `injection.getNameForCredential()`. It then
  renames a first passkey through `getNameForWallet` and the WebAuthn Signal API.
- The host in `packages/wallet-kit/src/host.ts` replaces an application's `eth_requestAccounts` params with
  `[{ connectChoice }]`, so an application cannot choose for the user.
- wallet-api never receives the passkey's name: `onCredentialCreated` in `createWalletApiInjection` ignores it.
- An invite's label is checked in `host.ts` and in wallet-api: 1 to 120 characters, without `\p{Cc}`, `\p{Cf}`, U+2028 or
  U+2029. The admin sees it before the invite is created, and the claim returns it as `label`.

## Goals / Non-Goals

**Goals:** a name the user recognises; no new way for an application to mislead the user; no personal data stored by Giano.

**Non-Goals:** names for passkeys added from Manage or by claim; a change to the transport protocol's envelope.

## Decisions

### D1. The brand is always first

The format is `<brand> · <name>`, built by the wallet. A compromised front end can choose the second part only. Some
authenticators truncate long names, and the brand survives that because it is first.

Alternative: use the application's name alone. Rejected: it can imitate another service.

### D2. The connect screen shows the full name

The connect request gains an optional `connect.newPasskeyName`, the full name. The host sets it only when the name is valid
and the offer has an action that creates a wallet. Today that is `held-passkey` and `default`. G66 also offers creation
with a session open, so the host derives the condition from the offer's actions, not from whether there is a session.
wallet-web shows the name as "New passkey name".

The host takes a new option, `appPasskeyNames`, off by default, like `nameNewPasskeys`. A bring-your-own wallet
enables it once its screen shows the field. Without the option, an upgrade would accept names its users never see.

The host passes the name to the provider only when the user chose the action that creates a wallet and the screen had
the field. If a session connect unexpectedly creates a passkey, that passkey gets the brand alone.

### D3. A connector option, sent as a connect param

`createGianoWalletProvider` gains `passkeyUserName?: string | (() => string | undefined)`. The function form is read at each
connect, because an application often creates the provider before it knows the user. The connector sends
`eth_requestAccounts` with `[{ passkeyUserName }]`. An option on the provider works with wagmi, whose `connect` passes no
params through our connector.

G66 also adds connect params (`loginHint`, `prompt`). They sit next to `passkeyUserName` in the same object, and both
changes ignore an invalid value.

A function that throws counts as no name. The name travels in the transport message, never in a URL.

Compatibility: an older wallet replaces the params and ignores the name. An older connector sends none. Both give a
working connect.

### D4. An invalid name is ignored, not refused

The rule is the invite label's rule. The regular expression and the length move to one exported function in
`wallet-transport`, which the connector and the host already depend on. wallet-api keeps its own copy.

The name is cosmetic, and most connects sign in and create nothing. A refusal would lock out a user whose email the rule
does not accept. The connector warns in the console, without the name, so the developer can find the cause.

Alternative: refuse with -32602, as `inviteMember` does. Rejected for the reason above.

### D5. The host passes the name outside the connect params

The provider's `request` gains an optional second argument, `{ passkeyName }`, with the full name. The host sets it on the
`eth_requestAccounts` call. The params stay `[{ connectChoice }]`. The provider uses `passkeyName` when it is a non-empty
string, else `getNameForCredential()`. It never reads a name from the params. The name belongs to that one call, so a
concurrent connect on another chain cannot read it. The injection interface does not change.

The separation matters for a bring-your-own wallet that calls `createGianoProvider` without the wallet-kit host. If such a
wallet forwards an application's params, the application still cannot set the name, because the provider reads no name from
them. The wallet must not forward them, though: the provider reads `connectChoice` from them, so an application could choose
for the user. A wallet that sets the argument itself must build the name with `passkeyName(brand, name)` and show it first.
The guide says so.

Alternative: forward `[{ connectChoice, passkeyName }]`. Rejected: an application whose params are forwarded could set the
whole name, without the brand, the character rule or the connect screen.

### D6. No rename after creation

wallet-kit stops passing `walletName`, so nothing calls the Signal API. The optional `getNameForWallet`, `walletName` and
`signalPasskeyName` stay in wallet-core, because they are published and a bring-your-own wallet may use them.

`passkeyName(brand, name?, _now?)` is also published. The deprecated third parameter stays, still ignored, so a caller that
passes it compiles. A caller that still passes a wallet address as the second argument gets the brand alone.

### D7. Giano stores nothing; invites reuse their label

Storing the name would let passkeys added later carry it. It would also put an email in Giano's database or in browser
storage, with retention and deletion duties, and add a migration. The benefit is small, so it is left out.

An invite already has a label that the admin approved, so its passkey uses it. `depositPasskeyIntoPendingAddition` passes the
claimed label to the `userName` function as a second argument. The host's label rule already applies; `passkeyName` checks it
again, and falls back to the brand.

## Risks / Trade-offs

- [Two passkeys of one wallet with no app-provided name look identical in the password manager] → The guide recommends that
  every application provide a name. After sign-in, Manage tells them apart by device, browser and provider.
- [Passkeys of two wallets of one user can have the same name] → Accepted. Two first passkeys get the same name when the
  application provides the same name both times. Passkeys added from Manage or by claim show the brand alone, whatever
  their wallet. The user may pick the wrong wallet in the sign-in picker, and must then connect again with the other
  passkey. G65 removes the address on purpose, and the archived design of `passkey-naming-ux` rejected the date and a
  counter. A distinguishing part can be a later change.
- [One user's first passkey carries their email, and one added later shows the brand alone] → Accepted with D7. Storing the
  name can be a later change.
- [An email is visible in the password manager, which may sync or be shared] → The guide says so. The application decides
  what to provide.
- [A compromised front end provides a misleading second part] → The brand prefix (D1), the connect screen (D2) and the
  character rule (D4) limit it. They do not remove it.
- [The member sees the invite's label only after creating the passkey] → The admin saw it before the invite was created.
- [G64 and G66 change the same connect screen, and G66 the same connect params] → The new line is one element. Whichever change lands second adapts it, and
  uses G64's word "account".

## Migration Plan

Publish the packages and deploy wallet-web in any order (D3). To roll back, revert and publish a patch. Passkeys created
meanwhile keep their names.
