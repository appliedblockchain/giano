// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPaymaster} from '@account-abstraction/contracts/interfaces/IPaymaster.sol';
import {PackedUserOperation} from '@account-abstraction/contracts/interfaces/PackedUserOperation.sol';
import {PaymasterTestBase} from './PaymasterTestBase.sol';
import {GianoPaymaster} from '../../src/paymaster/GianoPaymaster.sol';

contract PaymasterContractSigner {
    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

contract ValidationTest is PaymasterTestBase {
    uint256 internal constant SIG_FAILED = 1;

    address internal wallet = makeAddr('wallet');

    function setUp() public override {
        super.setUp();
        _fund(TENANT_A, 1 ether);
    }

    function _validate(PackedUserOperation memory op, uint256 maxCost) internal returns (bytes memory ctx, uint256 vd) {
        vm.prank(address(ENTRY_POINT));
        return paymaster.validatePaymasterUserOp(op, keccak256('userOpHash'), maxCost);
    }

    function _validOp() internal view returns (PackedUserOperation memory) {
        return _sponsoredOp(_defaultOpParams(wallet), TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
    }

    // -----------------------------------------------------------------------------------------

    function test_validate_acceptsAValidAuthorisation() public {
        OpParams memory p = _defaultOpParams(wallet);
        uint48 validUntil = uint48(block.timestamp + 120);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, validUntil, 0, DEFAULT_FEE_WEI);

        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);

        (bytes16 tenantId, uint128 feeWei, uint256 executionGasLimit, address sender, bytes32 hash) = abi.decode(
            ctx,
            (bytes16, uint128, uint256, address, bytes32)
        );
        assertEq(tenantId, TENANT_A);
        assertEq(feeWei, DEFAULT_FEE_WEI);
        assertEq(executionGasLimit, uint256(p.callGasLimit) + uint256(p.pmPostOpGasLimit));
        assertEq(sender, wallet);
        assertEq(hash, keccak256('userOpHash'));

        // packValidationData(false, validUntil, validAfter)
        assertEq(vd, (uint256(validUntil) << 160));
    }

    function test_validate_usesECDSAWithoutInspectingSignerCode() public {
        PackedUserOperation memory op = _validOp();
        // ECDSA recovery must not introduce EXTCODESIZE or a call to the signer,
        // even if the signer address happens to have code.
        vm.etch(sponsor, hex'60006000fd');
        (, uint256 vd) = _validate(op, 0.001 ether);
        assertTrue(vd != SIG_FAILED);
    }

    function test_validate_zeroEstimationSignatureReturnsFailureWithoutCallingSigner() public {
        PackedUserOperation memory op = _validOp();
        for (uint256 i = 52 + 65; i < op.paymasterAndData.length; i++) {
            op.paymasterAndData[i] = 0;
        }
        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
        assertEq(ctx.length, 0);
    }

    function test_validate_rejectsERC1271EvenWhenRegisteredContractAcceptsSignature() public {
        PaymasterContractSigner signer = new PaymasterContractSigner();
        vm.prank(signerAdmin);
        paymaster.addSigner(address(signer));
        PackedUserOperation memory op = _validOp();
        bytes20 contractSigner = bytes20(address(signer));
        for (uint256 i = 0; i < 20; i++) {
            op.paymasterAndData[52 + 45 + i] = contractSigner[i];
        }
        // The ERC-1271 contract accepts everything, but ECDSA recovery returns the
        // backend key rather than this contract. There must be no ERC-1271 fallback.
        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
        assertEq(ctx.length, 0);
    }

    function test_validate_rejectsLongSignaturesWithoutERC1271Fallback() public {
        PackedUserOperation memory op = _validOp();
        op.paymasterAndData = abi.encodePacked(op.paymasterAndData, hex'00');
        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
        assertEq(ctx.length, 0);
    }

    function test_validate_pinsTheValidityWindow() public {
        PackedUserOperation memory op = _sponsoredOp(_defaultOpParams(wallet), TENANT_A, 5000, 4000, DEFAULT_FEE_WEI);
        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, (uint256(5000) << 160) | (uint256(4000) << 208));
    }

    function test_validate_revertsForAnyCallerOtherThanTheEntryPoint() public {
        PackedUserOperation memory op = _validOp();
        vm.expectRevert(GianoPaymaster.NotEntryPoint.selector);
        vm.prank(outsider);
        paymaster.validatePaymasterUserOp(op, keccak256('h'), 0.001 ether);
    }

    function test_validate_revertsWhenPaused() public {
        vm.prank(pauser);
        paymaster.pause();
        PackedUserOperation memory op = _validOp();
        vm.expectRevert(GianoPaymaster.PaymasterPaused.selector);
        _validate(op, 0.001 ether);
    }

    function test_validate_revertsOnAnUnknownVersionByte() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        bytes memory pmad = op.paymasterAndData;
        pmad[52] = 0x02; // the version byte
        op.paymasterAndData = pmad;

        vm.expectRevert(GianoPaymaster.BadPaymasterData.selector);
        _validate(op, 0.001 ether);
    }

    function test_validate_revertsOnTruncatedPaymasterData() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _bareOp(p);
        op.paymasterAndData = abi.encodePacked(_paymasterPrefix(p), uint8(0x01), TENANT_A);

        vm.expectRevert(GianoPaymaster.BadPaymasterData.selector);
        _validate(op, 0.001 ether);
    }

    function test_validate_revertsForAnUnregisteredTenant() public {
        bytes16 unknown = bytes16(uint128(0xDEAD));
        PackedUserOperation memory op = _sponsoredOp(_defaultOpParams(wallet), unknown, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.UnknownTenant.selector, unknown));
        _validate(op, 0.001 ether);
    }

    function test_validate_revertsForADisabledTenant() public {
        vm.prank(tenantAdmin);
        paymaster.setTenantEnabled(TENANT_A, false);

        PackedUserOperation memory op = _validOp();
        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.TenantDisabled.selector, TENANT_A));
        _validate(op, 0.001 ether);
    }

    function test_validate_revertsForAKeyThatIsNotInTheSignerSet() public {
        vm.prank(signerAdmin);
        paymaster.removeSigner(sponsor);

        PackedUserOperation memory op = _validOp();
        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.UnauthorisedSigner.selector, sponsor));
        _validate(op, 0.001 ether);
    }

    /// @dev A revoked key must fail on the cheap membership test, never on the cryptography — that
    ///      is what makes revocation an immediate stop rather than a slow one.
    function test_validate_rejectsARevokedKeyEvenWithAPerfectlyValidSignature() public {
        PackedUserOperation memory op = _validOp();
        vm.prank(signerAdmin);
        paymaster.removeSigner(sponsor);

        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.UnauthorisedSigner.selector, sponsor));
        _validate(op, 0.001 ether);
    }

    /// @dev A bad signature must come back as SIG_VALIDATION_FAILED rather than a revert, so the
    ///      bundler reads it as an invalid operation rather than a paymaster fault.
    function test_validate_returnsSigValidationFailedForATamperedSignature() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        bytes memory pmad = op.paymasterAndData;
        pmad[pmad.length - 2] = bytes1(uint8(pmad[pmad.length - 2]) ^ 0xFF);
        op.paymasterAndData = pmad;

        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
        assertEq(ctx.length, 0);
    }

    /// @dev The signature covers the fee, so a user cannot lower what their tenant is charged.
    function test_validate_rejectsAnAlteredFee() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        bytes memory signed = op.paymasterAndData;
        bytes memory tampered = abi.encodePacked(
            _paymasterPrefix(p),
            _authorisationHeader(TENANT_A, uint48(block.timestamp + 120), 0, uint128(1), sponsor)
        );
        // keep the original signature, swap only the fee
        for (uint256 i = 52 + 65; i < signed.length; i++) {
            tampered = abi.encodePacked(tampered, signed[i]);
        }
        op.paymasterAndData = tampered;

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    /// @dev The signature covers the tenant, which is what stops a user redirecting the charge to
    ///      somebody else's balance.
    function test_validate_rejectsARedirectedTenant() public {
        _fund(TENANT_B, 1 ether);
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        bytes memory signed = op.paymasterAndData;
        bytes memory tampered = abi.encodePacked(
            _paymasterPrefix(p),
            _authorisationHeader(TENANT_B, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI, sponsor)
        );
        for (uint256 i = 52 + 65; i < signed.length; i++) {
            tampered = abi.encodePacked(tampered, signed[i]);
        }
        op.paymasterAndData = tampered;

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationForADifferentSender() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        op.sender = makeAddr('someoneElse');

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationReplayedOnADifferentNonce() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        op.nonce = 1;

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    /// @dev A deployment operation: `initCode` is the factory address followed by its call data.
    function _sponsoredDeploymentOp(
        address factory,
        bytes memory factoryData
    ) internal view returns (PackedUserOperation memory op) {
        OpParams memory p = _defaultOpParams(wallet);
        uint48 validUntil = uint48(block.timestamp + 120);
        op = _bareOp(p);
        op.initCode = abi.encodePacked(factory, factoryData);
        bytes32 digest = _authorisationDigest(op, p, TENANT_A, validUntil, 0, DEFAULT_FEE_WEI);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sponsorKey, digest);
        op.paymasterAndData = abi.encodePacked(
            _paymasterPrefix(p),
            _authorisationHeader(TENANT_A, validUntil, 0, DEFAULT_FEE_WEI, sponsor),
            r,
            s,
            v
        );
    }

    function test_validate_acceptsAnAuthorisationThatSignsTheInitCode() public {
        PackedUserOperation memory op = _sponsoredDeploymentOp(makeAddr('factory'), hex'5fbfb9cf0102');

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertTrue(vd != SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationWhoseInitCodeFactoryWasSwapped() public {
        bytes memory factoryData = hex'5fbfb9cf0102';
        PackedUserOperation memory op = _sponsoredDeploymentOp(makeAddr('factory'), factoryData);
        op.initCode = abi.encodePacked(makeAddr('otherFactory'), factoryData);

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationWhoseInitCodeDataWasAltered() public {
        address factory = makeAddr('factory');
        PackedUserOperation memory op = _sponsoredDeploymentOp(factory, hex'5fbfb9cf0102');
        op.initCode = abi.encodePacked(factory, hex'5fbfb9cf0103');

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationWhoseInitCodeWasDropped() public {
        PackedUserOperation memory op = _sponsoredDeploymentOp(makeAddr('factory'), hex'5fbfb9cf0102');
        op.initCode = '';

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_rejectsAnAuthorisationReplayedOnADifferentChain() public {
        PackedUserOperation memory op = _validOp();
        vm.chainId(block.chainid + 1);

        (, uint256 vd) = _validate(op, 0.001 ether);
        assertEq(vd, SIG_FAILED);
    }

    function test_validate_refusesWhenTheBalanceCannotCoverGasPlusFeePlusOverhead() public {
        OpParams memory p = _defaultOpParams(wallet);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_B, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        _fund(TENANT_B, 0.0002 ether);

        uint256 maxCost = 0.001 ether;
        uint256 expected = maxCost +
            DEFAULT_FEE_WEI +
            _overheadWei(p.maxFeePerGas, uint256(p.callGasLimit) + uint256(p.pmPostOpGasLimit));

        vm.expectRevert(
            abi.encodeWithSelector(GianoPaymaster.InsufficientTenantBalance.selector, TENANT_B, expected, 0.0002 ether)
        );
        _validate(op, maxCost);
    }

    /// @dev The on-chain check is a backstop, and it must account for the fee and overhead as well
    ///      as the gas — otherwise a balance that covers gas alone would still overdraw.
    function test_validate_countsFeeAndOverheadTowardsTheBalanceCheck() public {
        OpParams memory p = _defaultOpParams(wallet);
        uint256 maxCost = 0.001 ether;
        uint256 overhead = _overheadWei(p.maxFeePerGas, uint256(p.callGasLimit) + uint256(p.pmPostOpGasLimit));

        // exactly enough for gas alone: must refuse
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_B, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        _fund(TENANT_B, maxCost);
        vm.expectRevert(
            abi.encodeWithSelector(
                GianoPaymaster.InsufficientTenantBalance.selector,
                TENANT_B,
                maxCost + DEFAULT_FEE_WEI + overhead,
                maxCost
            )
        );
        _validate(op, maxCost);

        // exactly enough for gas + fee + overhead: must accept
        _fund(TENANT_B, DEFAULT_FEE_WEI + overhead);
        _validate(op, maxCost);
    }

    function test_validate_refusesATenantCarryingADeficit() public {
        // drive TENANT_B into deficit by settling more than it holds
        _fund(TENANT_B, 0.001 ether);
        bytes memory ctx = abi.encode(TENANT_B, DEFAULT_FEE_WEI, uint256(300_000), wallet, keccak256('h'), uint256(0));
        vm.prank(address(ENTRY_POINT));
        paymaster.postOp(IPaymaster.PostOpMode.opSucceeded, ctx, 0.01 ether, 1 gwei);
        assertGt(paymaster.getTenant(TENANT_B).deficit, 0);

        _fund(TENANT_B, 1 ether);
        // funding cleared the deficit, so authorisation works again
        PackedUserOperation memory op = _sponsoredOp(_defaultOpParams(wallet), TENANT_B, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);
        _validate(op, 0.001 ether);
    }

    function test_validate_blocksWhileTheDeficitStands() public {
        _fund(TENANT_B, 0.001 ether);
        bytes memory ctx = abi.encode(TENANT_B, DEFAULT_FEE_WEI, uint256(300_000), wallet, keccak256('h'), uint256(0));
        vm.prank(address(ENTRY_POINT));
        paymaster.postOp(IPaymaster.PostOpMode.opSucceeded, ctx, 0.01 ether, 1 gwei);

        uint256 deficit = paymaster.getTenant(TENANT_B).deficit;
        PackedUserOperation memory op = _sponsoredOp(_defaultOpParams(wallet), TENANT_B, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.TenantInDeficit.selector, TENANT_B, deficit));
        _validate(op, 0.001 ether);
    }

    /// @dev The configured fee is timelocked; the signer set is not. A correctly signed
    ///      authorisation must still not charge more than the configured fee.
    function test_validate_rejectsAFeeAboveTheConfiguredFee() public {
        uint128 inflated = DEFAULT_FEE_WEI + 1;
        PackedUserOperation memory op = _sponsoredOp(
            _defaultOpParams(wallet),
            TENANT_A,
            uint48(block.timestamp + 120),
            0,
            inflated
        );

        vm.expectRevert(
            abi.encodeWithSelector(GianoPaymaster.FeeAboveConfigured.selector, TENANT_A, inflated, DEFAULT_FEE_WEI)
        );
        _validate(op, 0.001 ether);
    }

    function test_validate_acceptsAFeeBelowTheConfiguredFee() public {
        uint128 discounted = DEFAULT_FEE_WEI - 1;
        PackedUserOperation memory op = _sponsoredOp(
            _defaultOpParams(wallet),
            TENANT_A,
            uint48(block.timestamp + 120),
            0,
            discounted
        );

        (bytes memory ctx, ) = _validate(op, 0.001 ether);
        (, uint128 feeWei, , , ) = abi.decode(ctx, (bytes16, uint128, uint256, address, bytes32));
        assertEq(feeWei, discounted);
    }

    /// @dev A tenant override replaces the default as the ceiling, in both directions.
    function test_validate_checksTheFeeAgainstTheTenantOverride() public {
        uint128 overrideFee = DEFAULT_FEE_WEI / 2;
        vm.prank(feeAdmin);
        paymaster.setTenantFee(TENANT_A, true, overrideFee);

        // the default fee is now above this tenant's ceiling
        PackedUserOperation memory op = _validOp();
        vm.expectRevert(
            abi.encodeWithSelector(GianoPaymaster.FeeAboveConfigured.selector, TENANT_A, DEFAULT_FEE_WEI, overrideFee)
        );
        _validate(op, 0.001 ether);

        // the override itself is accepted
        op = _sponsoredOp(_defaultOpParams(wallet), TENANT_A, uint48(block.timestamp + 120), 0, overrideFee);
        _validate(op, 0.001 ether);
    }

    /// @dev The tenant pays only in `postOp`. A limit too small for it to finish would let the
    ///      EntryPoint take the gas from the deposit with the tenant never charged, so a correctly
    ///      signed authorisation must still be refused.
    function test_validate_rejectsAPostOpGasLimitBelowTheFloor() public {
        uint256 floor = paymaster.MIN_POST_OP_GAS_LIMIT();
        OpParams memory p = _defaultOpParams(wallet);
        p.pmPostOpGasLimit = uint128(floor - 1);
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        vm.expectRevert(abi.encodeWithSelector(GianoPaymaster.PostOpGasLimitTooLow.selector, floor - 1, floor));
        _validate(op, 0.001 ether);
    }

    function test_validate_rejectsAPostOpGasLimitOfOne() public {
        OpParams memory p = _defaultOpParams(wallet);
        p.pmPostOpGasLimit = 1;
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        vm.expectRevert(
            abi.encodeWithSelector(GianoPaymaster.PostOpGasLimitTooLow.selector, 1, paymaster.MIN_POST_OP_GAS_LIMIT())
        );
        _validate(op, 0.001 ether);
    }

    function test_validate_acceptsAPostOpGasLimitAtTheFloor() public {
        OpParams memory p = _defaultOpParams(wallet);
        p.pmPostOpGasLimit = uint128(paymaster.MIN_POST_OP_GAS_LIMIT());
        PackedUserOperation memory op = _sponsoredOp(p, TENANT_A, uint48(block.timestamp + 120), 0, DEFAULT_FEE_WEI);

        (bytes memory ctx, uint256 vd) = _validate(op, 0.001 ether);
        assertTrue(vd != SIG_FAILED);
        assertGt(ctx.length, 0);
    }

    /// @dev wallet-api refuses to sign a limit below `PAYMASTER_MIN_POST_OP_GAS_LIMIT` from the
    ///      package's `paymaster.ts`. If that value drifted from the contract's, wallet-api would sign
    ///      operations the contract refuses, or sign limits too small for settlement.
    function test_validate_postOpFloorMatchesTheOffChainValue() public view {
        string memory source = vm.readFile('paymaster.ts');
        string[] memory parts = vm.split(source, 'export const PAYMASTER_MIN_POST_OP_GAS_LIMIT = ');
        assertEq(parts.length, 2, 'paymaster.ts must declare PAYMASTER_MIN_POST_OP_GAS_LIMIT exactly once');
        string memory literal = vm.replace(vm.split(parts[1], 'n;')[0], '_', '');
        assertEq(vm.parseUint(literal), paymaster.MIN_POST_OP_GAS_LIMIT());
    }
}
