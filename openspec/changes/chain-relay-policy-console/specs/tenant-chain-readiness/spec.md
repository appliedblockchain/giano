## MODIFIED Requirements

### Requirement: The refusal names its rule
A refusal for the tenant's paymaster record SHALL be recorded in the decision log under the rule `paymaster-tenant`, failed, with a detail that says whether the tenant is not registered or disabled on the paymaster. A tenant whose configuration is off, missing or unparseable SHALL keep the rule and reason it has today. The sponsorship rules SHALL run first: an operation they refuse for any reason other than the chain's balance (`insufficient-balance`, `tenant-in-deficit`) SHALL keep that reason, because it is about the tenant's own settings, which the app's team can fix, and SHALL NOT carry a failed `paymaster-tenant` result.

#### Scenario: Detail for a disabled tenant
- **WHEN** a decision is refused because the tenant is disabled on the paymaster
- **THEN** its rule results include `paymaster-tenant`, failed, with the detail `disabled on the paymaster`

#### Scenario: Sponsorship switched off
- **WHEN** a tenant that is not registered on the paymaster has sponsorship switched off
- **THEN** the refusal is `sponsorship-disabled` under the rule `sponsorship-enabled`, as before

#### Scenario: A target outside the allowlist
- **WHEN** a tenant that is not registered on the paymaster has sponsorship on, and the operation calls a contract outside its allowlist
- **THEN** the refusal is `contract-not-allowed`, with no failed `paymaster-tenant` result
