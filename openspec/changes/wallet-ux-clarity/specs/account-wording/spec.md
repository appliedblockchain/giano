# Spec Delta

## Purpose

Defines the words the Stock Wallet uses for the user's Smart Account and for an external address that owns it, so
that a non-technical user meets one term for each.

## ADDED Requirements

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
