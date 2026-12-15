# Escrow Market: moving a first-generation Giano wallet to Next Gen

A reference client app, built like `services/custom-example`. Escrow Market is a fictional marketplace that pays freelancers through escrow. Its wallet is **built in**: a first-generation Giano wallet on its own origin, with its own passkeys and its own backend, on EntryPoint v0.7.

The app shows how such a client moves its users to **Next Gen Giano** without changing their wallet address, balance or escrows. After the move it uses Next Gen exactly as every other integration does: through `@appliedblockchain/giano-connector`, against the stock wallet, wallet-api, bundler and paymaster.

## What is real

| Piece | Here |
| --- | --- |
| Next Gen Giano | **The e2e stack, unmodified**: stock wallet-web at `wallet.localhost`, wallet-api, giano-bundler, the sponsorship paymaster. The app reaches it through the connector SDK, plus the tenant admin API from its backend. |
| First-generation wallet | Giano's own `GianoSmartWallet` with two overrides (EntryPoint v0.7, presence-only passkeys) and Giano's own factory (`e2e/devnet/legacy`). |
| EntryPoint v0.7, v0.7 bundler | The public EntryPoint v0.7 at its canonical address, and [Alto](https://github.com/pimlicolabs/alto) v1.2.8, from the stack's `legacy` profile. |
| Passkeys | Real WebAuthn. The embedded wallet's passkeys belong to `escrow.localhost`; the Giano passkey belongs to `wallet.localhost`. |
| Escrow Market | **Invented for this example**: the marketplace, its backend (`src/server`), and its escrow and demo-dollar contracts. |

The backend has **no sign-in**: any caller can act for any user id. A real client gates its user and move routes on its own session, and hands the import's claim code only to the page that started the move, because whoever holds the code can deposit a passkey into the import. This backend already never stores or returns the code after it opens the import.

## The move, step by step

1. **Use the embedded wallet.** Create an account. The backend registers it through the first-generation factory, gives it test ETH for gas and 1,000 demo dollars (dUSD). Then send some, open an escrow and fund it. Every operation is signed by your Escrow Market passkey and goes through EntryPoint v0.7.
2. **Open Giano.**
   - The backend opens an import with Giano's tenant admin API (`POST /v1/admin/wallet-imports`). The admin key stays on the server.
   - The app opens the stock wallet's import page, `http://wallet.localhost/?import=<code>`, where you create your Giano passkey. The page requires user verification.
   - The wallet shows the passkey's fingerprint and hands the key back to this app.
3. **Check and confirm.** The app checks the key against Giano's copy and shows the same fingerprint. You confirm once with your Escrow Market passkey. That is one v0.7 operation: `executeBatch[addOwnerPublicKey(Giano passkey), upgradeToAndCall(Next Gen implementation)]`.
4. **Giano takes over.** The backend completes the import. Giano checks the chain before it binds the address.
5. **Use your Giano wallet.**
   - Connect through the SDK. You sign in with the Giano passkey, and the account is the same address.
   - Release the escrow, send dUSD, or open and fund a new escrow. Each is an `eth_sendTransaction` that the Giano wallet signs and Giano sponsors.
   - Funding is two confirmations, each from its own click: **1. Allow** lets the escrow take the amount, then **2. Fund with Giano** funds it. The stock wallet signs one transaction per request, and a browser opens its pop-up only straight after a click.

After the move, two checks are available:
- **Try the old way.** A v0.7 operation is refused with `AA23`, because the account now accepts EntryPoint v0.9 only.
- **Can my Escrow Market passkey still sign?** An ERC-1271 read. The old passkey stays an owner, but Next Gen requires user verification. To see a passkey that never verified you lose the ability to sign, tick **"Ask my device for presence only"** when you create the account.

## Run it

You need Docker, Node 22+, pnpm and **Chrome**, which serves passkeys on `*.localhost`. From the repository root:

```sh
pnpm install --frozen-lockfile
pnpm -r --filter "@appliedblockchain/giano-legacy-migration-example^..." build

# The e2e stack, with the first-generation pieces (legacy profile) and port 80 for portless
docker compose --profile portless --profile legacy -f deploy/docker-compose.e2e.yml up --build -d --wait
pnpm -F @appliedblockchain/giano-e2e portless:up

pnpm demo:legacy          # http://escrow.localhost
```

Allow pop-ups for `escrow.localhost`, because the Giano wallet opens in a pop-up. The app's records are kept in `demos/legacy-migration/.data`. Delete that folder when you restart the stack, because the chain starts over.

The settings are environment variables with the stack's defaults (`src/server/config.ts`): `PORT`, `APP_ORIGIN`, `GIANO_WALLET_URL`, `RPC_URL`, `BUNDLER_V07_URL`, `GIANO_WALLET_API_URL`, `GIANO_TENANT_ADMIN_KEY` and `CHAIN_ID`. The app is a dApp of the stack's `stock` tenant.

## Tests

```sh
pnpm -F @appliedblockchain/giano-legacy-migration-example test   # the backend and the v0.7 wallet, on the running stack
pnpm -F @appliedblockchain/giano-e2e test:legacy                 # the whole move in Chromium, with virtual authenticators
```

## Layout

```
src/server   the app's backend: accounts, demo dollars, escrows, the v0.7 bundler proxy, Giano admin calls
src/shared   the first-generation wallet as a viem smart account (EntryPoint v0.7), WebAuthn encoding
src/web      the page: the embedded wallet, the move, and the Giano wallet through the connector SDK
test         backend suite against the running stack
```
