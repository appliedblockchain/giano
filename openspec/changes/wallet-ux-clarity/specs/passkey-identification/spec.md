# Spec Delta

## MODIFIED Requirements

### Requirement: One discoverable sign-in on the wallet origin
The wallet origin SHALL offer a single sign-in that lets the browser list every passkey the device holds for it, and SHALL sign in to the wallet the chosen passkey is bound to. Because that sign-in cannot create a passkey, the signed-out view SHALL also offer creating a new account (`createWallet()`). After a sign-in, a logout or a session ended by wallet-api, the wallet SHALL drop any account a provider still holds, and an owner change SHALL be signed only from the account of the signed-in wallet.

#### Scenario: A new user
- **WHEN** a user with no passkey opens the signed-out wallet origin
- **THEN** "Create a new account" creates a passkey and a wallet

#### Scenario: Switching wallets
- **WHEN** a user changes an owner on wallet X, logs out, signs in with a passkey of wallet Y and adds a passkey
- **THEN** the owner change is signed from wallet Y's account

#### Scenario: A passkey added from another device
- **WHEN** a device signs in with a passkey it created through a claim
- **THEN** it signs in to the wallet that passkey joined, through the same sign-in as any other passkey

## ADDED Requirements

### Requirement: The new passkey's name field looks editable
On the step shown after a passkey is created, the stock wallet SHALL show the name in a field with a visible border and
an edit icon, also when the name is prefilled. Activating the icon SHALL move the focus to the field. The icon SHALL
have an accessible name.

#### Scenario: A prefilled name
- **WHEN** the step opens with a prefilled name
- **THEN** the field shows its border and the edit icon before the user interacts with it

#### Scenario: Using the icon
- **WHEN** the user activates the edit icon
- **THEN** the name field has the focus and the user can type
