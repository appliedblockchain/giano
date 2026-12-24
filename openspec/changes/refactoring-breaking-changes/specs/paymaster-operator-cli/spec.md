# Spec Delta

## Purpose

Defines the `giano-paymaster` operator command line: when it sends a transaction, what each command means, which flags it accepts and which environment variables it reads.

## ADDED Requirements

### Requirement: A write needs an explicit confirmation
A command that sends a transaction SHALL send it only after an interactive confirmation or with `--yes`. `--json` SHALL NOT confirm a write.

#### Scenario: Script without --yes
- **WHEN** a script runs `giano-paymaster pause --json` without `--yes`
- **THEN** the command exits non-zero, says `--yes` is needed, and sends nothing

### Requirement: Each command has one meaning
A command SHALL NOT read or write depending on the number of its arguments. The stake commands are `stake show` and `stake add <amount>`; the treasury commands `treasury show` and `treasury withdraw`; the fee commands `set-fee default <fee>`, `set-fee tenant <tenant> <fee>` and `set-fee clear <tenant>`. A read SHALL NOT need a signing key.

#### Scenario: Reading the stake on a public chain
- **WHEN** an operator runs `giano-paymaster stake show` without a private key
- **THEN** the stake is printed

#### Scenario: Former form
- **WHEN** an operator runs `giano-paymaster stake 0.5`
- **THEN** the command exits non-zero and names `stake add`

### Requirement: Unknown flags are refused
The command line SHALL refuse a flag it does not define, naming it, before any request is sent.

#### Scenario: Mistyped flag
- **WHEN** an operator runs a write with `--yse`
- **THEN** the command exits non-zero naming `--yse`

### Requirement: Each value has one environment name
The signing key SHALL be read from `PAYMASTER_PRIVATE_KEY`, the paymaster from `SPONSORSHIP_PAYMASTER_ADDRESS`, the timelock from `PAYMASTER_TIMELOCK` and its delays from `PAYMASTER_TIMELOCK_DELAYS`. The doctor SHALL read the same timelock names. The former names `GIANO_PAYMASTER_TIMELOCK` and `GIANO_PAYMASTER_TIMELOCK_DELAYS` SHALL NOT be read.

#### Scenario: Help
- **WHEN** an operator runs `giano-paymaster help`
- **THEN** the env names listed are the four above, and they match the README
