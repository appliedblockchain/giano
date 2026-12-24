// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IEntryPoint} from '@account-abstraction/contracts/interfaces/IEntryPoint.sol';
import {Test} from 'forge-std/Test.sol';

import {Static} from '../GianoSmartWallet/Static.sol';

/// @dev Installs the canonical EntryPoint v0.9 at its canonical address: the real runtime bytecode
///      (`Static.ENTRY_POINT_BYTES`), so tests exercise the contract that production calls rather
///      than a mock.
abstract contract EntryPointFixture is Test {
    IEntryPoint internal constant ENTRY_POINT = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);

    function _installEntryPoint() internal {
        vm.etch(address(ENTRY_POINT), Static.ENTRY_POINT_BYTES);
    }
}
