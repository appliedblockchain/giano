## Why

There is no current picture of the wallet popup's screens and the steps that lead to them. The one we have, a page made by hand
on 17 December 2026, was out of date within two weeks: screens were added and the wording changed. We want a public page that
follows `main` by itself.

## What Changes

- A public **wallet storybook** on GitHub Pages: one lane per user story, a real screenshot of every wallet popup screen in
  light and dark, and labelled arrows for the action that leads from one screen to the next.
- Each lane is a **flow script** in the repository. It declares the lane's screens and arrows, and drives the real wallet to
  photograph them. The page is built from the scripts; no diagram is kept apart from them.
- On a merge to `main` that touches the wallet UI or what it is built from, and on demand, CI captures every screen and
  publishes the site. Screenshots are never committed.
- **One pull-request check**: a PR that changes the wallet UI without changing the storybook fails, unless a commit in it says,
  with a reason, that the storybook needs no change. The check compares changed files only. It takes no screenshots.
- `AGENTS.md` tells agents to update the flow script in the PR that changes a screen, and when the exemption may be used.

Out of scope: the admin console, the demo app's own screens, the bring-your-own wallet, previews on PRs and image comparison.

## Capabilities

### New Capabilities

- `wallet-storybook`: the public site of wallet popup screens, how it is captured and published, and the pull-request check that
  keeps it up with the UI.

### Modified Capabilities

None.

## Impact

- `e2e/storybook/`: the flow scripts, the capture helper and the site generator, with their own Playwright config.
- `.github/workflows/storybook.yml` (new). `.github/workflows/e2e.yml`: its stack set-up moves to a local action that both
  workflows use.
- `.github/workflows/ci.yml`: the new check as a job that `CI passed` needs. `scripts/check-storybook.mjs` and its test.
  `scripts/ci-local.jobs.mjs`: an entry for the job.
- `AGENTS.md`, `e2e/README.md`.
- Repository settings: a repository admin sets GitHub Pages to deploy from GitHub Actions, once.
- No change to any published package or service, so no changeset. No new dependency.
