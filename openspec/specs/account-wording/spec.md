# account-wording Specification

## Purpose

Defines the words the Stock Wallet uses for the user's Smart Account and for an external address that owns it, so
that a non-technical user meets one term for each. Also defines that its texts do not name the app itself, and how it
shows a service error.

## Requirements

### Requirement: The Stock Wallet calls the user's account an account
Text the Stock Wallet shows SHALL call the user's Smart Account an "account", and SHALL NOT use the word "wallet" except
in a third party's name or a tenant's brand name. This covers labels, headings, explanations, warnings, errors and the
page title, whichever Giano package writes them. It SHALL NOT use "account" for the user's record in wallet-api. Text that
sends the user to the management screen SHALL describe the action and SHALL NOT quote the label of an application's
button.

#### Scenario: Connect screen
- **WHEN** an application asks to connect on a device that never signed in
- **THEN** the screen offers "Create a new account" and no Giano text on the screen says "wallet"

#### Scenario: Management screen, signed out
- **WHEN** a signed-out user opens the management screen
- **THEN** its heading reads "Manage your account"

#### Scenario: Management screen, signed in
- **WHEN** a signed-in user opens the management screen
- **THEN** the card that shows the Smart Account's address is headed "Account"

#### Scenario: A passkey that could not be saved
- **WHEN** a new passkey is an owner on-chain but wallet-api could not save it
- **THEN** the message says that saving failed, and uses "account" only for the Smart Account

#### Scenario: A text that sends the user to the management screen
- **WHEN** a passkey is refused on a network and the screen explains how to use it there
- **THEN** the text tells the user to manage their account on another device, and quotes no button of the application

#### Scenario: An error message from a Giano package
- **WHEN** an owner change fails and the screen shows the message a Giano package wrote
- **THEN** the message says "account", not "wallet"

#### Scenario: A tenant's brand contains the word
- **WHEN** the tenant's brand name is "Acme Wallet"
- **THEN** the brand name is shown unchanged

### Requirement: The texts do not name the app
Text that is about the Stock Wallet itself, or about a service behind it, SHALL be worded so that it names neither. It
SHALL NOT use "wallet", "account", "Giano", "this app" or the tenant's brand name for them. The header SHALL show the
brand name and no other text. The page title SHALL be "Giano".

#### Scenario: A transaction that cannot be explained
- **WHEN** an application sends a transaction the Stock Wallet has no description for
- **THEN** the heading reads "This transaction cannot be explained"

#### Scenario: A transaction to approve
- **WHEN** the screen says what approving a transaction does
- **THEN** the text says that it is signed and submitted, and names no service

#### Scenario: The header
- **WHEN** the Stock Wallet opens for a tenant whose brand name is "Acme"
- **THEN** the header shows only "Acme"

### Requirement: A service error is shown in the Stock Wallet's own words
When a service, a network or the passkey prompt fails in the management screen, the Stock Wallet SHALL show its own text:
a specific one for an error code the user can act on, and one general text for any other. It SHALL NOT show the raw text
of the error, and SHALL write that text to the console with its code. The error codes SHALL NOT change.

#### Scenario: A code the user can act on
- **WHEN** a sign-in is refused with the code `credential-removed`
- **THEN** the screen tells the user to sign in with a different passkey, in text that does not say "wallet"

#### Scenario: Any other failure
- **WHEN** a user starts to add a passkey and wallet-api answers 500
- **THEN** the screen shows the general text, with no path, status or service name, and the console has the raw text

#### Scenario: A failure on one network
- **WHEN** an owner change fails on one network with an error from a service
- **THEN** that network's row shows the Stock Wallet's own text, not the raw error

#### Scenario: Two networks refuse sponsorship for different reasons
- **WHEN** an owner change is refused on two networks, each for its own reason
- **THEN** each network's row names its own reason

#### Scenario: Sponsorship cannot be checked on a later network
- **WHEN** an owner change is confirmed on one network and sponsorship cannot be checked on the next
- **THEN** the second network's row says that the change was not applied there, and does not say that no passkey was used

#### Scenario: A change that was sent but not confirmed
- **WHEN** an owner change was sent on a network and its confirmation cannot be read
- **THEN** that network's row says that the change was sent and may still apply, and to check the owner list before a retry

#### Scenario: Too many open requests
- **WHEN** a user starts to add a passkey and wallet-api answers 429 with the code `too-many-pending`
- **THEN** the screen says that too many requests are open and that the user can cancel one or wait

#### Scenario: A message a Giano package wrote for the user
- **WHEN** an addition stops because its code was already used
- **THEN** the screen shows that explanation, not the general text

### Requirement: A setup or request error shows no technical text
When its configuration cannot be loaded, the Stock Wallet SHALL say that the page is not set up correctly and that the
user should contact the application's team. When an application sends a malformed transaction, the review SHALL explain
that the application has to fix it. Neither screen SHALL show the raw text of the error, and both SHALL write it to the
console.

#### Scenario: The configuration cannot be loaded
- **WHEN** the Stock Wallet opens and its configuration is missing or invalid
- **THEN** the screen reads "This page is not set up correctly. Contact the application's team.", and the console has the raw text

#### Scenario: A malformed transaction
- **WHEN** an application sends a transaction that cannot be read
- **THEN** the review explains that the application has to fix the request, shows no raw error, and the console has it

### Requirement: An external owner is an external address
The Stock Wallet SHALL call an owner that is an Ethereum address, not a passkey, an "external address", and SHALL NOT
call it an "account". The action that adds one SHALL read "Add an external Ethereum address". The same term SHALL be
used where such an owner is listed, added, removed or reported missing on a network.

#### Scenario: Adding an external address
- **WHEN** a signed-in user opens the management screen
- **THEN** the action to add an address reads "Add an external Ethereum address"

#### Scenario: An unnamed external owner in the list
- **WHEN** the owner list shows an address owner that has no name
- **THEN** its title reads "External address", distinct from the Smart Account's own "Address"

#### Scenario: What an external address is granted
- **WHEN** the user reviews an external address before adding it
- **THEN** the text calls it an external address, and "account" means only the Smart Account it will control

#### Scenario: Missing on a network
- **WHEN** an external address is an owner on one network and not on another
- **THEN** the repair note calls it an external address and names the action "Add an external Ethereum address"
