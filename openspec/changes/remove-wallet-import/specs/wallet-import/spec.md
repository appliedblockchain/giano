# Spec Delta

## REMOVED Requirements

### Requirement: Only the tenant's backend opens an import
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: An import is refused for an account that is not importable
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: A slot is claimed with its code on the tenant's wallet origin
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: The new passkey is deposited inert, with user verification
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: The tenant's backend can read a slot
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: Completion binds the credential only after the chain confirms
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: Slots expire
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: A filled slot stays completable after its window
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done. Slots still filled are completed or decided on before the release (task 1.1).
**Migration**: None for integrators: the routes answer `404`.

### Requirement: The imported credential records where its passkey is stored
**Reason**: No passkey is imported any more. Imported credentials keep the fields they were given.
**Migration**: None.

### Requirement: Registration waits for an import in progress
**Reason**: No import is in progress any more, so registration no longer looks for one.
**Migration**: None: registration behaves as it did before imports.

### Requirement: An imported credential signs in and transacts like any other
**Reason**: Moved to `imported-wallets` ("An imported credential keeps signing in and transacting"): it holds for imported credentials after the removal.
**Migration**: See `imported-wallets`.

### Requirement: An imported wallet acts only where it is deployed
**Reason**: Moved to `imported-wallets`, unchanged: it holds for imported wallets after the removal.
**Migration**: See `imported-wallets`.

### Requirement: The wallet origin shows the key and returns it only to an allowed origin
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.

### Requirement: Every import transition is audited
**Reason**: No import transitions happen any more. The entries already written are kept; see `imported-wallets`.
**Migration**: See `imported-wallets`.

### Requirement: The completion entry is a complete record of the import
**Reason**: No import completes any more. The entries already written are kept; see `imported-wallets` ("The audit record of each import is kept").
**Migration**: See `imported-wallets`.

### Requirement: The import client is not part of a published SDK
**Reason**: Wallet imports served one client's migration, which admins and engineers judged done.
**Migration**: None for integrators: the routes answer `404`. A user who never moved keeps their first-generation wallet, or moves by creating a Giano wallet and transferring funds and escrows by hand.
