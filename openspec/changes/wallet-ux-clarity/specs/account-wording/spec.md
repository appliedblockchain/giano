# Spec Delta

## Purpose

Defines the words the stock wallet uses for the user's Giano account and for an external address that owns it, so
that a non-technical user meets one term for each.

## ADDED Requirements

### Requirement: The stock wallet calls the user's account an account
User-facing text written by the stock wallet SHALL call the user's Giano account an "account", and SHALL NOT use the
word "wallet" except in a third party's name. This covers labels, headings, explanations, warnings, errors and the
page title. Text the stock wallet receives and shows, such as a tenant's brand name or a message from a library, is
not covered.

#### Scenario: Connect screen
- **WHEN** an application asks to connect on a device that never signed in
- **THEN** the screen offers "Create a new account" and no text written by the stock wallet says "wallet"

#### Scenario: Management screen
- **WHEN** a signed-in user opens the management screen
- **THEN** its heading reads "Manage your account"

#### Scenario: A tenant's brand contains the word
- **WHEN** the tenant's brand name is "Acme Wallet"
- **THEN** the brand name is shown unchanged

### Requirement: An external owner is an external address
The stock wallet SHALL call an owner that is an Ethereum address, not a passkey, an "external address", and SHALL NOT
call it an "account". The action that adds one SHALL read "Add an external Ethereum address". The same term SHALL be
used where such an owner is listed, added, removed or reported missing on a network.

#### Scenario: Adding an external address
- **WHEN** a signed-in user opens the management screen
- **THEN** the action to add an address reads "Add an external Ethereum address"

#### Scenario: An unnamed external owner in the list
- **WHEN** the owner list shows an address owner that has no name
- **THEN** its title reads "External address", distinct from the Giano account's own "Address"

#### Scenario: Missing on a network
- **WHEN** an external address is an owner on one network and not on another
- **THEN** the repair note calls it an external address and names the action "Add an external Ethereum address"
