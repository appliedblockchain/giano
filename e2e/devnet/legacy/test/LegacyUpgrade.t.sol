// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from 'forge-std/Test.sol';
import {GianoSmartWallet} from 'giano/GianoSmartWallet.sol';
import {GianoSmartWalletFactory} from 'giano/GianoSmartWalletFactory.sol';
import {LegacyGianoSmartWallet} from '../src/LegacyGianoSmartWallet.sol';

/// The upgrade a migration performs: a first-generation account's owner adds a key and switches the
/// proxy to the Next Gen implementation in one batch. The owner here is an address, so the batch
/// can be sent directly, without an EntryPoint.
contract LegacyUpgradeTest is Test {
    address internal owner = makeAddr('owner');
    GianoSmartWalletFactory internal factory;
    GianoSmartWallet internal nextGen;

    function setUp() public {
        factory = new GianoSmartWalletFactory(address(new LegacyGianoSmartWallet()));
        nextGen = new GianoSmartWallet();
    }

    function test_upgradeKeepsAddressAndOwnersAndSwitchesEntryPoint() public {
        bytes[] memory owners = new bytes[](1);
        owners[0] = abi.encode(owner);
        GianoSmartWallet account = GianoSmartWallet(payable(address(factory.createAccount(owners, 0))));
        assertEq(account.entryPoint(), 0x0000000071727De22E5E9d8BAf0edAc6f37da032);

        bytes32 x = bytes32(uint256(1));
        bytes32 y = bytes32(uint256(2));
        GianoSmartWallet.Call[] memory calls = new GianoSmartWallet.Call[](2);
        calls[0] = GianoSmartWallet.Call(address(account), 0, abi.encodeCall(account.addOwnerPublicKey, (x, y)));
        calls[1] = GianoSmartWallet.Call(
            address(account), 0, abi.encodeWithSignature('upgradeToAndCall(address,bytes)', address(nextGen), '')
        );
        vm.prank(owner);
        account.executeBatch(calls);

        assertEq(account.implementation(), address(nextGen));
        assertEq(account.entryPoint(), 0x433709009B8330FDa32311DF1C2AFA402eD8D009);
        assertTrue(account.isOwnerAddress(owner));
        assertTrue(account.isOwnerPublicKey(x, y));
        assertEq(account.nextOwnerIndex(), 2);
    }
}
