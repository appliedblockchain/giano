---
name: merge-danger
description: Classify a pull request's merge danger, a one-way or two-way door plus its blast radius, then label the PR, write the assessment into its description and record it in the review ledger. Use during /pr-pipeline finalize, when the developer asks how risky a PR is, or asks to classify, door-label or rate the merge danger of a PR.
argument-hint: "<PR#>"
---

# Merge danger

Judge how hard the PR is to walk back, and what it could break, from the diff itself.

- **Two-way door:** cheap to roll back. Reverting the merge commit and redeploying restores the old state.
- **One-way door:** destructive, or a decision that can't easily be reversed: once it is merged and shipped, a revert
  does not undo its effect. Data changed or deleted, bytecode or addresses fixed on chain, a version published, a
  contract with outside consumers broken, real environments changed.
- **Critical:** a one-way door whose failure would lose data or funds, open a security hole, or take a production
  environment or every user down.
- **Blast radius:** who and what the change can affect if it is wrong. Consider all of it: consumers of an API or
  package, other services, deployed clients, layout shift, mobile responsiveness, accessibility, performance, cost,
  environments, operators.

## Procedure

1. Read the PR: `gh pr view <PR#> --json number,title,body,headRefOid,changedFiles,labels`, and every changed file
   with `gh api --paginate --slurp "repos/{owner}/{repo}/pulls/<PR#>/files?per_page=100"`, including each renamed
   file's old path. If the list has fewer files than `changedFiles` (GitHub stops at 3000), classify one-way with the
   reason `incomplete-diff`. Read the diff of the files that matter (`gh pr diff <PR#>`, or `git diff` on the branch
   when GitHub refuses a large diff), and the changesets the PR adds.
2. Decide. A path alone is a hint, not the verdict: read what the change does. One file that is one-way makes the PR
   one-way. When in doubt, choose one-way and say why.
3. For each reason, use a short kebab-case id (the examples' ids when they fit). The developer overrides reasons by id.
4. Label the PR, replacing the other label:
   `gh pr edit <PR#> --add-label door:<one-way|two-way> --remove-label door:<two-way|one-way>`.
5. Write the section below into the PR description, between the markers. Replace an existing section; otherwise
   append it. Keep the rest of the description byte for byte (`gh pr view <PR#> --json body -q .body` to a file, edit,
   `gh pr edit <PR#> --body-file <file>`).
6. Record it: `node scripts/pr-ledger.mjs record <PR#> --stage classify --sha <headRefOid> --outcome <one-way|two-way> [--rules <ids>] --notes "<blast radius in one line>"`.
   A one-way entry needs `--rules`.
7. Tell the developer in one line: the door, and for a one-way door the reasons and that a human reviewer is needed.

```md
<!-- merge-danger -->
## Merge danger

> [!WARNING]
> **Critical one-way door.** <what can't be undone, and the worst case>. Needs a human reviewer who knows <area>.

**Door:** one-way | two-way. <one sentence: why it can or can't be walked back>

**Reasons:** <id>: <why> (`<file>`, `<file>`) — one line each; "none" for a two-way door

**Blast radius:** <who and what it can affect, most serious first>
<!-- /merge-danger -->
```

Leave out the warning block unless the PR is critical.

## Examples

From the path rules this skill replaced. Use them as calibration, not as a lookup table.

| Change | Door | Reason id | Why |
|---|---|---|---|
| Adds `services/wallet-api/migrations/0042_*.sql` | one-way | `db-migration` | migrations are applied to live data. Critical when it drops or rewrites columns or rows |
| Changes `packages/contracts/src/`, `releases/`, `storage-layout/`, `deployments/`, `address-overrides.json`, `release-fingerprints.ts` | one-way, usually critical | `contracts` | sets bytecode, CREATE2 addresses and upgrade layouts; holds funds |
| Changes `services/wallet-api/openapi/` or `packages/wallet-transport/src/` incompatibly | one-way | `wire-format` | deployed clients already speak this format. Additive, optional fields are two-way |
| Changes `infra/`, `deploy/helm/`, `deploy/chains/`, `release.yml`, `deploy.yml` | one-way | `infrastructure` | changes real environments. Critical for production networking, IAM, secrets or data stores |
| A changeset with a `major` bump | one-way | `major-release` | a published npm version can't be unpublished |
| Only `services/wallet-web` components and styles | two-way | none | revert and redeploy. Blast radius: layout shift, mobile, accessibility for wallet users |
| A comment or typo fix under `infra/` | two-way | none | nothing reaches an environment; the old path rule flagged it, which is why it is now a judgement |

Beyond them, in any codebase:

- **One-way:** deleting or backfilling data, deleting buckets, queues or topics, rotating or revoking keys, removing
  or renaming a public API, event or config key, publishing to a registry or app store, sending email or webhooks in
  bulk, changing an on-chain parameter, a third-party contract, a data retention change.
- **Two-way:** UI, copy, internal refactors with tests, new endpoints or optional fields, dependency patch bumps,
  tests, docs, CI that only gates, a feature behind a flag that is off.
