# Spec Delta

## Purpose

Defines the conventions shared by the contract operator tools (the deploy CLI, the wizard, the launcher, the doctor and paymaster provisioning): which environment variable holds which signing key, and how a chain profile is selected.

## ADDED Requirements

### Requirement: Each signing key has one environment name
The contract tools SHALL read the canonical deployer's key from `CANONICAL_DEPLOYER_PRIVATE_KEY`, the role admin's key from `ROLE_ADMIN_PRIVATE_KEY` and the upgrader's key from `UPGRADER_PRIVATE_KEY`, and from no other name. The Helm chart's deployer job SHALL pass the deployer's key under `CANONICAL_DEPLOYER_PRIVATE_KEY`.

#### Scenario: Provisioning the paymaster
- **WHEN** an operator runs `provision:paymaster` with `ROLE_ADMIN_PRIVATE_KEY` set
- **THEN** the role admin signs the provisioning transactions

### Requirement: The former key name stops the tool
A contract tool or the paymaster CLI that finds `DEPLOYER_PRIVATE_KEY` set SHALL exit non-zero before any request, naming the variable that replaces it for that tool. It SHALL NOT continue as if no key were set.

#### Scenario: Deploy with the former name
- **WHEN** `deploy:cli core` runs with only `DEPLOYER_PRIVATE_KEY` set
- **THEN** it exits non-zero naming `CANONICAL_DEPLOYER_PRIVATE_KEY`, and does not run as a verify-only deployment

### Requirement: One way to select a chain profile
Every contract tool SHALL select a chain profile with `--chain <name>` or `--chain-config <file>`, and SHALL take the chain id from the profile. `--config`, `--profile` and `GIANO_PROFILE` SHALL NOT be accepted. A tool SHALL refuse to continue when the RPC's chain id differs from the profile's. `--network` stays as the network class of a chain that has no profile.

#### Scenario: Doctor with a profile
- **WHEN** an operator runs the doctor with `--chain base-sepolia` and no `--chain-id`
- **THEN** it checks the chain with the id the profile declares

#### Scenario: Chain without a profile
- **WHEN** the doctor runs against a local devnet chain with `--chain-id 31337` and no profile
- **THEN** it runs as before

#### Scenario: Former flag
- **WHEN** an operator passes `--profile` or `--config`
- **THEN** the tool exits non-zero and names `--chain` and `--chain-config`

### Requirement: The executor is named by one variable
The doctor SHALL read the bundler executor's address from `--executor` or `BUNDLER_EXECUTOR_ADDRESS`, and SHALL NOT read `ALTO_EXECUTOR_ADDRESS`.

#### Scenario: Former variable only
- **WHEN** the doctor runs with only `ALTO_EXECUTOR_ADDRESS` set
- **THEN** it reports that no executor address was given
