// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GianoSmartWallet} from 'giano/GianoSmartWallet.sol';
import {WebAuthn} from 'webauthn-sol/WebAuthn.sol';

/// @title First-generation Giano wallet (test fixture)
///
/// @notice A Giano wallet as the first generation shipped it: Giano's own `GianoSmartWallet`,
///         accepting operations from EntryPoint v0.7 and passkey signatures that carry only the
///         user-presence flag. It adds no storage, so an owner can upgrade an account to the
///         Next Gen implementation in place (`upgradeToAndCall`) and keep its owners.
///
/// @dev For local stacks and tests only: it reproduces accounts that exist on chains today, so the
///      migration to Next Gen can be tested end to end. Never deploy it as a new wallet.
contract LegacyGianoSmartWallet is GianoSmartWallet {
    /// @notice The canonical EntryPoint v0.7.
    function entryPoint() public view virtual override returns (address) {
        return 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    }

    /// @dev Passkey owners verify without the user-verification flag; everything else is Giano's.
    function _isValidSignature(bytes32 hash, bytes calldata signature) internal view virtual override returns (bool) {
        SignatureWrapper memory sigWrapper = abi.decode(signature, (SignatureWrapper));
        if (sigWrapper.ownerBytes.length != 64) return super._isValidSignature(hash, signature);
        if (!isOwnerBytes(sigWrapper.ownerBytes)) return false;

        (uint256 x, uint256 y) = abi.decode(sigWrapper.ownerBytes, (uint256, uint256));
        WebAuthn.WebAuthnAuth memory auth = abi.decode(sigWrapper.signatureData, (WebAuthn.WebAuthnAuth));
        return WebAuthn.verify({challenge: abi.encode(hash), requireUV: false, webAuthnAuth: auth, x: x, y: y});
    }
}
