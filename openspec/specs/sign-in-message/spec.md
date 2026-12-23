# sign-in-message Specification

## Purpose

Defines how the Stock Wallet shows a Sign-In with Ethereum (EIP-4361) message, so that a user reads what they are
agreeing to without losing any warning or any part of what they sign.

## Requirements

### Requirement: A valid sign-in message may have any visible character in its statement
A valid sign-in message SHALL follow the EIP-4361 format exactly, with one extension: its statement MAY contain any
visible character, where the standard allows only some ASCII ones. The statement stays optional. When there is one, it
SHALL have at least one visible character, and the ASCII space SHALL be the only blank character in it. A message whose
resources grant capabilities (`urn:recap:`, ignoring letter case) is not a valid sign-in message here.

#### Scenario: A statement with accents that matches
- **WHEN** an application asks to sign a matching sign-in message with the statement "Accedi per vedere la tua identità"
- **THEN** that statement is the main text, and the full message is under "Show details", collapsed

#### Scenario: A statement with accents for another domain
- **WHEN** `https://evil.example` asks to sign a sign-in message for `app.example.com` whose statement has accents
- **THEN** the warning about the domain is shown with the full message

### Requirement: A matching sign-in message shows its statement
When a message to sign is a valid sign-in message whose domain, address and chain match the request, and whose `URI`
names the application's host, the screen SHALL show the message's statement as the main text and the full message in a
collapsed "Show details" section. When the message has no statement, the main text SHALL be "Sign in to `<domain>`".

#### Scenario: A statement
- **WHEN** an application asks to sign a matching sign-in message with the statement "Sign in to Portafino to continue"
- **THEN** that statement is the main text, and the full message is under "Show details", collapsed

#### Scenario: No statement
- **WHEN** a matching sign-in message from `app.example.com` has no statement
- **THEN** the main text reads "Sign in to app.example.com"

#### Scenario: Reading the full message
- **WHEN** the user opens "Show details"
- **THEN** the exact text being signed is shown, complete

### Requirement: The domain is compared with the application's origin
The message's domain SHALL match only when its host and port equal those of the requesting application's origin,
ignoring letter case and the default port of the origin's scheme. A subdomain or a parent domain SHALL NOT match. When
the message names a scheme, it SHALL equal the origin's scheme.

#### Scenario: Letter case and default port
- **WHEN** `https://app.example.com` asks to sign a message for `App.Example.com:443`
- **THEN** the domain matches

#### Scenario: A subdomain
- **WHEN** `https://app.example.com` asks to sign a message for `example.com`
- **THEN** the domain does not match

#### Scenario: Another port
- **WHEN** `http://localhost:3000` asks to sign a message for `localhost:4000`
- **THEN** the domain does not match

#### Scenario: Another scheme
- **WHEN** `http://app.example.com` asks to sign a message for `https://app.example.com`
- **THEN** the domain does not match

### Requirement: A mismatch shows a warning and the full message
When a valid sign-in message names a domain, an address or a chain other than the application's origin, the connected
account or the session's chain, the screen SHALL show a warning for each difference, naming both values, and the full
message outside any collapsed section. It SHALL NOT show the statement as the main text, and SHALL NOT block signing.

#### Scenario: Another site's domain
- **WHEN** `https://evil.example` asks to sign a sign-in message for `app.example.com`
- **THEN** a warning names both sites, the full message is visible, and the user can sign or reject

#### Scenario: Another address
- **WHEN** a sign-in message names an address that is not the connected account
- **THEN** a warning says so and the full message is visible

#### Scenario: Another chain
- **WHEN** a sign-in message names a chain that is not the session's chain
- **THEN** a warning says so and the full message is visible

#### Scenario: Two differences
- **WHEN** a sign-in message names another domain and another chain
- **THEN** both warnings are shown

#### Scenario: An expired message
- **WHEN** a matching sign-in message has an expiration time in the past
- **THEN** the statement is shown and no warning is added for the expiry

### Requirement: Any other message keeps the full view
A message that is not a valid sign-in message SHALL be shown in full, as any other message. That includes a message with
extra, missing, repeated or reordered fields, with text before or after the format, with a statement that is blank or has
a blank character other than the ASCII space, or with resources that grant capabilities.

#### Scenario: Extra text after the format
- **WHEN** a message follows the format and then adds a line of its own
- **THEN** the full message is shown and no statement is used as the main text

#### Scenario: A plain message
- **WHEN** an application asks to sign "hello"
- **THEN** the screen shows "hello" as before

#### Scenario: A message that grants capabilities
- **WHEN** a sign-in message lists a `urn:recap:` resource, in any letter case, such as `URN:ReCap:`
- **THEN** the full message is shown, not collapsed

#### Scenario: A blank statement
- **WHEN** the statement of a sign-in message holds only spaces or other blank characters
- **THEN** the full message is shown, not collapsed

#### Scenario: A line separator in the statement
- **WHEN** the statement of a sign-in message contains a Unicode line or paragraph separator
- **THEN** the full message is shown and the statement is not used as the main text

### Requirement: A URI on another host keeps the full view
A message whose domain, address and chain match, but whose `URI` has no host or a host other than the application's,
SHALL be shown in full, as any other message, with no warning about the `URI`. The hosts are compared ignoring letter
case. The port, the scheme and the path of the `URI` are not compared.

#### Scenario: A URI on the application's host
- **WHEN** `https://app.example.com` asks to sign a matching sign-in message whose `URI` is
  `https://app.example.com/register`
- **THEN** the statement is the main text

#### Scenario: A URI on another host
- **WHEN** `https://evil.example` asks to sign a message for `evil.example` whose `URI` is
  `https://app.example.com/login`
- **THEN** the full message is shown, not collapsed, and no warning is added for the `URI`

#### Scenario: Another domain and a URI on another host
- **WHEN** `https://evil.example` asks to sign a message whose domain and `URI` name `app.example.com`
- **THEN** the warning about the domain is shown with the full message

### Requirement: Warnings are never collapsed
Every warning on the sign screen SHALL be visible without opening "Show details".

#### Scenario: Hidden characters in a sign-in message
- **WHEN** a sign-in message contains a hidden or reordering character
- **THEN** the message is shown as hex with the existing warning, both outside any collapsed section
