# Spec Delta

## MODIFIED Requirements

### Requirement: Runtime configuration works across deployment shapes
The stock wallet SHALL accept the preference through its runtime configuration in deployments of one chain and of several, without rebuilding the frontend. Local development and custom wallet configuration SHALL support the same values and default.

#### Scenario: Operator enables preference
- **WHEN** an operator sets `prefer-mobile` and starts the stock wallet with a chain list of one chain or of several
- **THEN** its served configuration resolves the preference consistently across all served chains
