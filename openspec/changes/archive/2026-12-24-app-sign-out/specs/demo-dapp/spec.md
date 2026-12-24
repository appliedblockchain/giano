## ADDED Requirements

### Requirement: Sign-in section
The demo SHALL have a section that simulates an application's own login beside the Giano session: its users, the account on
record for each, connecting with `loginHint` and `prompt`, and signing out of the application alone, of both, or on a timeout.
It SHALL show both sessions, and say that an application cannot read Giano's. It SHALL refuse a returned address that is not
the signed-in user's.

#### Scenario: Signed out of the application alone
- **WHEN** Ana signs out of the application only, and Ben connects and continues with the account Giano offers
- **THEN** the application refuses the address as Ana's and disconnects

#### Scenario: Signed out of both
- **WHEN** Ana signs out of the application and Giano, and Ben connects
- **THEN** Giano asks Ben to sign in, and the ledger has the sign-out with its result

#### Scenario: A connector without signOut
- **WHEN** the installed connector has no `signOut()`
- **THEN** the controls that need it are disabled, and the section says how to run the demo on the workspace's connector

## MODIFIED Requirements

### Requirement: The demo depends only on the published Giano surface
The demo SHALL import Giano code only from `@appliedblockchain/giano-connector`'s default entry point. It SHALL NOT
import `@appliedblockchain/giano-contracts`, `@appliedblockchain/giano-wallet-core`, `-wallet-kit`, `-wallet-transport`,
or any workspace path. Anything a client needs and the demo cannot obtain through that surface SHALL be recorded as a
Giano finding, not worked around. In development only, the dev server MAY resolve the connector to the workspace's build,
to try a change before its release; a build SHALL always use the installed package.

#### Scenario: Internal import is rejected
- **WHEN** a source file imports a Giano package other than the connector, or a relative path outside the demo
- **THEN** the demo's lint step fails naming the file and the forbidden import

#### Scenario: Package resolution matches a client install
- **WHEN** the connector is installed from GitHub Packages instead of the workspace
- **THEN** no source file changes; only the dependency specifier changes

#### Scenario: Trying an unreleased connector
- **WHEN** the dev server starts with `DEMO_SDK=workspace`
- **THEN** the demo runs on the workspace's connector with no source file changed, and `pnpm build` with the same setting still
  bundles the installed package
