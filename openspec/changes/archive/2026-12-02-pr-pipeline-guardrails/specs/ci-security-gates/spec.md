# Spec Delta

## MODIFIED Requirements

### Requirement: Source analysis covers TypeScript and workflows
On every pull request that is not a draft, on a draft labelled `ci:full` (at its next push), and on `main`, CodeQL SHALL analyse the
JavaScript/TypeScript code and the GitHub Actions workflows. Marking a draft ready for review SHALL start the analysis.
A dismissed CodeQL alert SHALL have a register entry.

#### Scenario: New alert in a PR
- **WHEN** a PR that is ready for review introduces code that CodeQL reports as a high or critical security alert
- **THEN** the code scanning check on the PR fails

#### Scenario: Draft PR
- **WHEN** a commit is pushed to a draft PR without the `ci:full` label
- **THEN** CodeQL does not run, and it runs when the PR is marked ready for review

#### Scenario: Dismissal without an entry
- **WHEN** the weekly scan finds a dismissed CodeQL alert with no register entry
- **THEN** the weekly scan reports it as an open finding

### Requirement: Images are scanned before they are published
Every image that `docker.yml` builds SHALL be scanned for vulnerabilities on each architecture before it is pushed or
signed. `docker.yml` SHALL build on every pull request that is not a draft, on a draft labelled `ci:full`, and on
`main` and tags. The scan SHALL fail on a High or Critical vulnerability that has a fixed version and is not in the
register. A failed scan SHALL leave nothing pushed, tagged or signed for that image.

#### Scenario: Vulnerable package with a fix
- **WHEN** a built image contains a package with a Critical vulnerability that has a fixed version
- **THEN** the image job fails before the push, and no digest for it reaches GHCR or ECR

#### Scenario: Vulnerability with no fix
- **WHEN** a High vulnerability has no fixed version
- **THEN** the scan does not fail on it, and the report lists it

#### Scenario: Draft PR
- **WHEN** a commit is pushed to a draft PR without the `ci:full` label
- **THEN** no image is built on GitHub, and the build and scan run when the PR is marked ready for review
