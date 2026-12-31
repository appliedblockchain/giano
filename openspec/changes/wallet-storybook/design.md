## Context

See proposal.md for the motivation. What shapes the approach:

- `e2e/` already runs the wallet against a local stack with virtual passkeys. `e2e/dapp` has a button for each wallet request
  and exposes its provider as `window.giano`; `e2e/tests/helpers.ts` has the popup, passkey and seeding helpers.
- The set-up of that stack is about 100 lines of `e2e.yml`. Recent E2E runs on `main` mostly took 7 to 10 minutes.
- `ci.yml` runs on every PR push, drafts included. E2E skips drafts.
- `check-ci-gate.mjs` needs every `ci.yml` job in `ci-passed` and forbids `continue-on-error` there.
  `check-ci-local.mjs` needs an entry for every job of a workflow that runs on `pull_request`.
- The wallet follows `prefers-color-scheme` in CSS only.
- Visual base: the hand-made page "Giano wallet popup states" (six lanes, 44 screens), an internal artifact.

## Goals / Non-Goals

**Goals:** the page keeps itself current; a PR author has one file to edit; a broken flow costs only its own screens.

**Non-Goals:** testing the wallet (E2E does that); proving on a PR that every state has a screen; image comparison; history of
older versions of the site.

## Decisions

### D1. A flow script declares its screens, then captures them
Each file in `e2e/storybook/flows/` exports one lane: its screens (id, title, description, and `simulated` or `unreachable`
with a reason), its arrows, and one or more scenarios that drive the popup and call `shot("<id>")`. The declaration is static,
so a scenario that breaks still leaves its boxes and arrows on the page. TypeScript limits `shot` to the declared ids.
*Alternative:* deriving screens from the calls made at run time. A failed run would then remove boxes instead of marking them.

### D2. Scenarios are independent Playwright tests
Each scenario starts from its own browser context and connects its own account, so one failure does not reach another. They run
with one worker, as E2E does, on a separate `playwright.storybook.config.ts` with one retry. The driver is `e2e/dapp`, not
the reference demo: it uses the connector from the workspace, while the demo installs the published one and could not open a
screen that is merged but not released. The application is a labelled pill on the page, not a screenshot.

### D3. Light and dark from one pass
`shot` switches the popup with `emulateMedia`, takes a full-page image per theme with animations off, and switches back. It
doubles the images, not the flows. The page has one switch for the screenshots and starts from the visitor's own preference.

### D4. The layout is computed
The capture first writes the declarations as JSON. A generator, `build-site.mjs`, reads them and the images and writes a
static folder. A screen's column is its
longest path from the lane's start, and its row follows declaration order; a screen can set its row or column when the result
is hard to read. The arrow routing, zoom, pan and viewer come from the artifact. The page uses system fonts, plain HTML and
no new dependency. `node --test` covers the layout, the validation of ids and arrows, and the "not captured" boxes.

### D5. Conditions are forced from outside
Playwright routes for failed or slow calls and a changed `config.json`, authenticator options for a synced passkey, chain
state for differing owners. Never a hook in the wallet. Two known cases probably stay `unreachable`: "This request is
malformed" and "Request blocked". The host refuses such requests before any consent screen, and an E2E test asserts it.

### D6. One local action sets up the stack
The steps of `e2e.yml` from the registry login to `Wait for services` move to `.github/actions/e2e-stack`, and both workflows
use it. A copy would drift each time the stack changes. The background start stays in `actions/github-script`, so the runtime
token still reaches only the compose process. Actions inside a local action are held to the same SHA pins by
`check-ci-gate.mjs`. *Alternative:* a fourth leg of `e2e.yml`. Its triggers, permissions and failure rules all differ.

### D7. The workflow publishes what it has
`storybook.yml` runs on `push` to `main` with a path filter (`services/wallet-web`, the packages in its Dockerfile, the
connector, `e2e/storybook`, `e2e/dapp`, the workflow and the stack action) and on `workflow_dispatch`.

- `capture`: `contents: read`. Starts the stack, captures, builds the site, uploads it. The capture step may fail; the build
  step fails only when no screen was captured. Missing screens go to the job summary as warnings.
- `deploy`: only on `main`; `pages: write` and `id-token: write`, no checkout and no secret. It publishes the upload.

Runs on `main` share one concurrency group and do not cancel each other: a newer push waits, and replaces one that is already
waiting. With no `pull_request` trigger, the workflow adds nothing to PRs and needs no local-CI entry.

*Alternative:* GitBook, synced from the repository. It publishes what is committed, so the screenshots would have to be
committed, and its pages do not suit a map of lanes that the reader zooms and pans.

### D8. The PR check compares files, with an exemption in a commit
`scripts/check-storybook.mjs` diffs `origin/<base>...HEAD`, as the changeset check does. UI source is
`services/wallet-web/src/**` and `services/wallet-web/index.html`, without tests. A storybook update is any change under
`e2e/storybook/flows/`.

Many UI commits change wording, styling or a bug and leave the map as it is; `main` refreshes those screenshots anyway. With no
way to say so, authors would make empty edits to pass. The exemption is a commit trailer, `Storybook-Unchanged: <reason>`,
read from the PR's own commits. *Alternatives:* a label, but `ci.yml` does not run when a label is added; a line in the PR
description, which has the same problem and does not stay in git history.

The check is its own job, `storybook-policy`, in `ci-passed`. Outside a PR, when `ci.yml` is the release gate, it exits with
success, because `ci-passed` counts a skipped job as a failure. Locally it is a `githubOnly` policy entry, like its neighbours.

### D9. Delivered as two stacked PRs
First the whole pipeline with the Connect lane, then the other lanes. The check comes last, in the second PR: turned on
earlier, it would ask authors to update lanes that do not exist yet.

## Risks / Trade-offs

- [The check sees files, not screens: any edit to a flow script passes, and a new state inside an old view is not named] →
  the message lists the changed views, `AGENTS.md` says what to update, and review covers the rest.
- [A change in `packages/wallet-kit` can add a state with no change in `services/wallet-web`] → a new state needs a view to
  show it, so the UI source nearly always changes too. Counting wallet-kit would fail many PRs that change no screen.
- [A flow breaks and nobody notices, because runs stay green] → the page shows its number of missing screens at the top, and
  the run's summary lists them.
- [Moving E2E's set-up breaks E2E] → that PR runs the full E2E workflow before it is merged.
- [Fingerprints, addresses and codes differ on each capture] → harmless: nothing compares images.
- [The public page makes the wallet's screens easy to copy for phishing] → the source is already public and the wallet is
  reachable by anyone; the page adds no new information.

## Migration Plan

1. A repository admin sets Pages to deploy from GitHub Actions, before the first PR is merged. Without it, only `deploy` fails.
2. Merge the first PR; the push to `main` publishes the site.
3. Merge the second PR; the check applies to PRs from then on. Open PRs that change the wallet UI must update a flow script or
   add the trailer once they contain it.

Rollback: unpublish Pages in the settings, and revert. Nothing else depends on the site.
