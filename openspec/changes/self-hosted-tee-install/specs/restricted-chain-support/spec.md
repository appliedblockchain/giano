# Spec Delta

## ADDED Requirements

### Requirement: User operation lookups read through their own RPC
A chain's `bundler` section SHALL accept `lookupRpcUrl`, a URL. When it is set, `eth_getUserOperationReceipt` and `eth_getUserOperationByHash` SHALL read the chain only through it, and estimation and submission SHALL keep the section's `rpcUrl`, else the shared one. When it is unset, the lookups SHALL read where submission reads.

#### Scenario: Lookups on the public RPC
- **WHEN** a chain sets `bundler.rpcUrl` to the node and `bundler.lookupRpcUrl` to the chain's public RPC
- **THEN** estimation and submission read the node, and both lookups read only the public RPC

#### Scenario: Unset
- **WHEN** a chain sets no `lookupRpcUrl`
- **THEN** the lookups read the same RPC as submission, as before this change

#### Scenario: Lookup RPC on another chain, or unreachable
- **WHEN** a chain's `lookupRpcUrl` reports another chain ID, or does not answer
- **THEN** the bundler keeps that chain waiting, with the reason, and does not serve it
