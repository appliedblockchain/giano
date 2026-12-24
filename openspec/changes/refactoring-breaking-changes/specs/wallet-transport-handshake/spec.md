# Spec Delta

## Purpose

Defines what the dApp side and the wallet popup exchange when they connect over postMessage, and how a version mismatch is reported.

## ADDED Requirements

### Requirement: A protocol version mismatch is answered
When the wallet host receives a handshake whose protocol version it does not speak, it SHALL answer with a nack whose reason is `protocol-version`, stamped with the version the sender used. The client SHALL report that nack as a refused handshake, not as a timeout.

#### Scenario: Client on another protocol version
- **WHEN** a client sends a handshake with a protocol version the host does not speak
- **THEN** the client fails with a refused handshake that names `protocol-version`, without waiting for the handshake timeout

#### Scenario: Message from another origin
- **WHEN** a message with another protocol version arrives from an origin that is not the pinned dApp origin
- **THEN** the host does not answer it

### Requirement: The handshake carries no capabilities field
The handshake messages SHALL NOT carry `capabilities`, and neither side SHALL accept it as an option. A peer of an earlier release that still sends the field SHALL be accepted, and the field ignored.

#### Scenario: Earlier client
- **WHEN** a client of the previous major sends a handshake with `capabilities: []`
- **THEN** the handshake completes

### Requirement: Each side reports its real version
The connector SHALL send its package version as `sdkVersion`, and the wallet host SHALL send the wallet's version as `walletVersion`. Neither SHALL default to a placeholder such as `1.0.0`, `0.0.0` or `unknown`.

#### Scenario: Connector version
- **WHEN** a dApp built on connector 10.0.0 connects
- **THEN** the wallet host sees `sdkVersion` `10.0.0`
