## Purpose

A public page that shows every screen of the stock wallet popup and the steps that lead to it, kept up with `main`
automatically, so that anyone can see what a user sees without running Giano.

## ADDED Requirements

### Requirement: The storybook shows the wallet popup's user stories as lanes
The site SHALL show one lane per user story of the stock wallet popup. Each lane SHALL show its screens as screenshots of the
running wallet, joined by arrows labelled with the action or condition that leads from one to the next. Each screen SHALL have
a title and a description, and SHALL open at full size. The application's side SHALL appear only as the start or end of a flow.

#### Scenario: Reading a flow
- **WHEN** a visitor opens the Connect lane
- **THEN** they see each connect screen, and labelled arrows from the app's request to the return to the app

#### Scenario: Two devices
- **WHEN** a flow continues on a second device, such as adding a device by pairing code
- **THEN** the arrows between the two devices look different from the arrows within one device

### Requirement: Every screen is shown in light and dark
Every captured screen SHALL be captured in the wallet's light and dark themes. The site SHALL have one control that switches
all screenshots between them.

#### Scenario: Switching theme
- **WHEN** a visitor chooses dark
- **THEN** every captured screenshot shows the wallet's dark theme

### Requirement: The flow scripts are the only source of the map
Lanes, screens, descriptions and arrows SHALL come from the flow scripts in the repository. The site SHALL NOT need a second
definition. A script that names an arrow's end that does not exist, or declares one screen twice, SHALL fail the site's build.

#### Scenario: A screen is added
- **WHEN** a flow script gains a screen and the change is merged to `main`
- **THEN** the published site shows the screen in its lane with its arrows, with no other file edited

### Requirement: A screen that needs a forced condition says so
A screen that a normal run cannot reach SHALL be captured by creating its condition from outside the wallet, such as a failed
API call, and SHALL be labelled "Simulated condition". The wallet's code SHALL NOT be changed to reach a screen. A screen that
still cannot be reached SHALL be shown as a dashed box with the reason.

#### Scenario: A failed save
- **WHEN** the screen for a passkey name that could not be saved is captured by failing the save call
- **THEN** the site shows its screenshot labelled "Simulated condition"

#### Scenario: A screen that the wallet refuses earlier
- **WHEN** a screen exists only as a second layer behind an earlier refusal, and no outside condition reaches it
- **THEN** the site shows a dashed box with that reason and no screenshot

### Requirement: The site is published from main without committing screenshots
A push to `main` that changes the wallet UI, a package it is built from, or the storybook itself SHALL capture every screen
again and publish the site to GitHub Pages. A maintainer SHALL be able to start the same run by hand. Only `main` SHALL be
published. Generated screenshots and pages SHALL NOT be committed. The site SHALL show the commit and the date it was made from.

#### Scenario: A wallet screen changes
- **WHEN** a PR that changes a wallet screen is merged
- **THEN** the site is captured from the merged commit and published, with no commit or PR made by CI

#### Scenario: An unrelated change
- **WHEN** a push to `main` changes only files that the wallet and the storybook do not use
- **THEN** no capture runs

#### Scenario: Started by hand on another branch
- **WHEN** a maintainer starts the run on a branch other than `main`
- **THEN** the site is built and can be downloaded from the run, and the public site does not change

### Requirement: A failed capture does not stop the site
When some screens cannot be captured, the site SHALL still be published with the others, and each missing one SHALL be shown as
"Not captured in this build", never as an older screenshot. The run SHALL list the missing screens in its summary. When no
screen at all was captured, nothing SHALL be published and the previous site SHALL stay.

#### Scenario: One flow breaks
- **WHEN** a button that one flow script clicks was renamed
- **THEN** the site is published, that flow's later screens say "Not captured in this build", and every other flow is current

#### Scenario: The stack does not start
- **WHEN** the wallet cannot be started in CI
- **THEN** the run fails and the previous site stays online

### Requirement: A pull request that changes the wallet UI updates the storybook
CI SHALL fail a pull request that changes the stock wallet's UI source without changing a flow script, unless a commit of the
pull request carries a `Storybook-Unchanged:` trailer with a reason. The failure message SHALL name the changed UI files and
both ways to pass. The check SHALL compare the pull request with its own base, SHALL run on drafts, and SHALL NOT start the
wallet or take screenshots.

#### Scenario: A UI change with no storybook change
- **WHEN** a pull request changes a wallet view, no flow script, and has no exemption
- **THEN** the check fails, and names the view

#### Scenario: A UI change with a storybook change
- **WHEN** a pull request changes a wallet view and a flow script
- **THEN** the check passes

#### Scenario: A UI change that leaves the map as it is
- **WHEN** a pull request changes only styling or wording, and a commit has `Storybook-Unchanged: wording only, same screens`
- **THEN** the check passes and prints the reason

#### Scenario: An exemption with no reason
- **WHEN** the trailer is present and empty
- **THEN** the check fails

#### Scenario: A layer of a stack
- **WHEN** a pull request is stacked on another that changed the wallet UI, and changes no UI itself
- **THEN** the check passes on the upper pull request

#### Scenario: No UI change
- **WHEN** a pull request changes no wallet UI source
- **THEN** the check passes

### Requirement: The public site holds only local test data
Screens SHALL be captured only from the local test stack, with test tenants and virtual passkeys. The site SHALL NOT contain
secrets, client names, traces or logs, and SHALL load nothing from another host.

#### Scenario: A visitor opens the site
- **WHEN** the page loads
- **THEN** every request goes to the site's own host, and the accounts and names shown come from the local test stack
