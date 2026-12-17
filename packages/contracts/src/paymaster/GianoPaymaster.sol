// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from '@account-abstraction/contracts/interfaces/IEntryPoint.sol';
import {IPaymaster} from '@account-abstraction/contracts/interfaces/IPaymaster.sol';
import {PackedUserOperation} from '@account-abstraction/contracts/interfaces/PackedUserOperation.sol';
import {UserOperationLib} from '@account-abstraction/contracts/core/UserOperationLib.sol';
import {_packValidationData, SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from '@account-abstraction/contracts/core/Helpers.sol';

import {AccessControlEnumerableUpgradeable} from '@openzeppelin/contracts-upgradeable/access/extensions/AccessControlEnumerableUpgradeable.sol';
import {Initializable} from '@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol';
import {UUPSUpgradeable} from '@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol';
import {EIP712Upgradeable} from '@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol';
import {PausableUpgradeable} from '@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol';
import {ECDSA} from '@openzeppelin/contracts/utils/cryptography/ECDSA.sol';
import {Math} from '@openzeppelin/contracts/utils/math/Math.sol';
import {SafeCast} from '@openzeppelin/contracts/utils/math/SafeCast.sol';
import {EnumerableSet} from '@openzeppelin/contracts/utils/structs/EnumerableSet.sol';
import {SlotDerivation} from '@openzeppelin/contracts/utils/SlotDerivation.sol';
import {TransientSlot} from '@openzeppelin/contracts/utils/TransientSlot.sol';

/// @title Giano validating paymaster
///
/// @notice Sponsors ERC-4337 UserOperations that carry an authorisation signature from a Giano
///         signing key, debiting the sponsoring tenant's own segregated balance for the gas
///         consumed, a fixed platform fee credited to Giano's treasury, and an overhead allowance
///         covering the network costs this contract cannot observe at settlement.
///
/// @dev    The accounting invariant this contract preserves is
///
///           Sum(tenant balances) + treasury <= EntryPoint.balanceOf(address(this))
///
///         "at most", never "equal": the EntryPoint debits the deposit for `postOp`'s own gas and
///         for its penalty on over-estimated gas limits, both of which fall outside the
///         `actualGasCost` handed to `postOp`. The overhead allowance is therefore charged as a
///         deliberately generous upper bound so the ledger always falls at least as fast as the
///         deposit. The residue is unattributed slack, which is safe; equality would not be.
///
///         The EntryPoint takes each operation's prefund from the shared deposit at validation,
///         but the tenant is charged only at settlement. In between, the charge is held as an
///         in-flight reservation in transient storage. Validation counts it against the balance,
///         and `withdrawTenant` cannot take it, so neither a second operation in the same bundle
///         nor a withdrawal during execution can spend money that is already committed.
///
///         There is no owner and no superuser. Every privileged action is gated by its own role,
///         and every role's admin is `ROLE_ADMIN`, which in a real deployment is held by a
///         timelock. `DEFAULT_ADMIN_ROLE` is never granted.
///
/// @author Applied Blockchain (https://github.com/appliedblockchain/giano)
contract GianoPaymaster is
    IPaymaster,
    Initializable,
    AccessControlEnumerableUpgradeable,
    PausableUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable
{
    using UserOperationLib for PackedUserOperation;
    using EnumerableSet for EnumerableSet.AddressSet;
    using EnumerableSet for EnumerableSet.Bytes32Set;
    using SlotDerivation for bytes32;
    using TransientSlot for bytes32;
    using TransientSlot for TransientSlot.Uint256Slot;

    // ---------------------------------------------------------------------------------------
    // Roles
    // ---------------------------------------------------------------------------------------

    /// @notice Grants and revokes every role below, including itself. Held by the timelock.
    bytes32 public constant ROLE_ADMIN = keccak256('giano.paymaster.ROLE_ADMIN');
    /// @notice May add and revoke sponsorship signing keys. May not move funds.
    bytes32 public constant SIGNER_ADMIN_ROLE = keccak256('giano.paymaster.SIGNER_ADMIN_ROLE');
    /// @notice May set the platform fee and per-tenant overrides. May not collect the fees it sets.
    bytes32 public constant FEE_ADMIN_ROLE = keccak256('giano.paymaster.FEE_ADMIN_ROLE');
    /// @notice May withdraw accrued treasury, capped at what has accrued. May not change the rate.
    bytes32 public constant FEE_COLLECTOR_ROLE = keccak256('giano.paymaster.FEE_COLLECTOR_ROLE');
    /// @notice May add, unlock and withdraw the EntryPoint stake. May not touch the deposit.
    bytes32 public constant STAKE_ADMIN_ROLE = keccak256('giano.paymaster.STAKE_ADMIN_ROLE');
    /// @notice May register tenants and enable or disable them. May not move their funds, and may
    ///         not change where they withdraw to.
    bytes32 public constant TENANT_ADMIN_ROLE = keccak256('giano.paymaster.TENANT_ADMIN_ROLE');
    /// @notice May change a tenant's withdrawal address. Separate from TENANT_ADMIN_ROLE because it
    ///         can redirect a tenant's funds, so it is held by the timelock while onboarding stays
    ///         immediate (R-48, G9).
    bytes32 public constant WITHDRAW_ADDRESS_ADMIN_ROLE = keccak256('giano.paymaster.WITHDRAW_ADDRESS_ADMIN_ROLE');
    /// @notice May set the overhead allowance and operational limits. May not move funds.
    bytes32 public constant PARAM_ADMIN_ROLE = keccak256('giano.paymaster.PARAM_ADMIN_ROLE');
    /// @notice May halt acceptance of new sponsorships. May not move funds or alter configuration.
    bytes32 public constant PAUSER_ROLE = keccak256('giano.paymaster.PAUSER_ROLE');
    /// @notice May replace the implementation. Held by the timelock; see R-50/R-51.
    bytes32 public constant UPGRADER_ROLE = keccak256('giano.paymaster.UPGRADER_ROLE');

    // ---------------------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------------------

    /// @dev The only `paymasterData` layout this implementation recognises.
    uint8 internal constant PAYMASTER_DATA_VERSION = 0x01;

    /// @dev Offsets within `paymasterData` (the bytes after the EntryPoint's 20+16+16 prefix).
    uint256 internal constant OFFSET_TENANT_ID = 1;
    uint256 internal constant OFFSET_VALID_UNTIL = 17;
    uint256 internal constant OFFSET_VALID_AFTER = 23;
    uint256 internal constant OFFSET_FEE_WEI = 29;
    uint256 internal constant OFFSET_SIGNER = 45;
    uint256 internal constant OFFSET_SIGNATURE = 65;

    /// @dev Minimum `paymasterData` length: the fixed header plus a 65-byte ECDSA signature.
    ///      Longer signatures fail ECDSA validation; contract signatures are not supported.
    uint256 internal constant MIN_PAYMASTER_DATA_LENGTH = OFFSET_SIGNATURE + 65;

    /// @dev EIP-712 type hash for the authorisation the Giano backend signs.
    bytes32 internal constant SPONSORSHIP_AUTHORISATION_TYPEHASH =
        keccak256(
            'SponsorshipAuthorisation(address sender,uint256 nonce,bytes32 initCodeHash,bytes32 callDataHash,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,uint256 paymasterVerificationGasLimit,uint256 paymasterPostOpGasLimit,bytes16 tenantId,uint48 validUntil,uint48 validAfter,uint128 feeWei)'
        );

    /// @dev Upper bound accepted for `penaltyBps`. The EntryPoint's own penalty is 10% (1000 bps);
    ///      the cap leaves room for a chain whose EntryPoint charges more without permitting a
    ///      value that would let a mis-set parameter drain a tenant.
    uint16 internal constant MAX_PENALTY_BPS = 5000;

    /// @dev Lower bound accepted for `penaltyBps`: the EntryPoint's own 10%. Charging less than the
    ///      penalty it levies lets the ledger fall slower than the deposit, breaking the invariant.
    uint16 internal constant MIN_PENALTY_BPS = 1000;

    /// @dev Bounds accepted for `postOpGasAllowance`. They are sanity bounds, not a calibration:
    ///      settlement costs ~10k gas with the treasury slot warm and ~50k cold (`Gas.t.sol`), and
    ///      the value that keeps the ledger falling at least as fast as the deposit is set per chain
    ///      from that measurement and the slack trend (40,000 by default). The floor sits above the
    ///      warm cost, so a typo such as 0 or 2 is refused; the ceiling stops a mis-set or hostile
    ///      value from burning tenant balances into slack.
    uint32 internal constant MIN_POST_OP_GAS_ALLOWANCE = 20_000;
    uint32 internal constant MAX_POST_OP_GAS_ALLOWANCE = 200_000;

    /// @notice The smallest `paymasterPostOpGasLimit` validation accepts.
    ///
    /// @dev    The tenant is charged only in `postOp`. If `postOp` runs out of gas, the EntryPoint
    ///         reverts it with `PostOpReverted` and still takes the gas from the deposit, so the
    ///         charge falls on the other tenants and the treasury. This floor stops a client from
    ///         asking for a limit too small for settlement to finish. It is a constant rather than a
    ///         parameter because settlement's gas is a property of this code, not of a deployment;
    ///         `Gas.t.sol` asserts that the worst case stays below it.
    uint256 public constant MIN_POST_OP_GAS_LIMIT = 100_000;

    // ---------------------------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------------------------

    /// @notice One tenant's mutable accounting and configuration.
    struct Tenant {
        bool registered;
        bool enabled;
        bool hasFeeOverride;
        address withdrawAddress;
        uint128 balance;
        uint128 deficit;
        uint128 feeWeiOverride;
    }

    /// @notice The authorisation header carried in `paymasterData`, decoded once per validation.
    struct Authorisation {
        bytes16 tenantId;
        uint48 validUntil;
        uint48 validAfter;
        uint128 feeWei;
        address signer;
    }

    /// @notice Everything `postOp` needs that it cannot read from the operation, pinned into the
    ///         validation context. All members are static, so it round-trips through the
    ///         `abi.encode` that `validatePaymasterUserOp` returns.
    struct SettlementContext {
        bytes16 tenantId;
        uint128 feeWei;
        uint256 executionGasLimit;
        address sender;
        bytes32 userOpHash;
        // The charge reserved at validation, released at settlement.
        uint256 reservedWei;
    }

    /// @dev The `Sponsored` event's fields, gathered in memory — see `_emitSponsored`.
    struct Settled {
        bytes16 tenantId;
        address sender;
        bytes32 userOpHash;
        uint256 gasCostWei;
        uint256 feeWei;
        uint256 overheadWei;
        uint256 newBalance;
        bool success;
    }

    /// @custom:storage-location erc7201:giano.storage.Paymaster
    struct PaymasterStorage {
        IEntryPoint entryPoint;
        mapping(bytes16 tenantId => Tenant) tenants;
        uint256 treasury;
        uint128 defaultFeeWei;
        uint32 postOpGasAllowance;
        uint16 penaltyBps;
        EnumerableSet.AddressSet signers;
        // The set of every registered tenant id, so the roster is enumerable directly from the
        // chain rather than only reconstructable from `TenantRegistered` logs. Appended after signers:
        // the ERC-7201 namespace makes adding a trailing field upgrade-safe (see storage-layout.mjs).
        // `bytes16` tenant ids are widened to `bytes32` for storage, since EnumerableSet has no
        // native `bytes16` set; the widening is left-aligned and round-trips losslessly.
        EnumerableSet.Bytes32Set tenantIds;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("giano.storage.Paymaster")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant PAYMASTER_STORAGE_LOCATION =
        0xd300d82671ae3bd8bef68c344f1237c18f73a9609dd918905fb2b2e3e09d5300;

    function _s() private pure returns (PaymasterStorage storage $) {
        assembly {
            $.slot := PAYMASTER_STORAGE_LOCATION
        }
    }

    /// @dev Base of the transient `tenantId => in-flight reservation (wei)` mapping. Transient, so
    ///      every reservation clears when the transaction ends. It never touches the persistent
    ///      storage layout.
    ///
    ///      If `postOp` reverts, the EntryPoint reverts its frame, release included, and does not
    ///      call it again. That reservation then stays held until the transaction ends, so later
    ///      `withdrawTenant` calls and validations for the tenant in the same transaction see a
    ///      smaller available balance. A reverted `postOp` also leaves the tenant uncharged while
    ///      the deposit still pays, which is why validation refuses a `paymasterPostOpGasLimit`
    ///      below `MIN_POST_OP_GAS_LIMIT`.
    ///
    ///      keccak256(abi.encode(uint256(keccak256("giano.transient.Paymaster.inFlight")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant IN_FLIGHT_TRANSIENT_LOCATION =
        0x1b310d53db5cf5675cdbf51c60538fb4a98cc81e6f94db0e5ad779e9c0210100;

    function _inFlight(bytes16 tenantId) private pure returns (TransientSlot.Uint256Slot) {
        return IN_FLIGHT_TRANSIENT_LOCATION.deriveMapping(bytes32(tenantId)).asUint256();
    }

    /// @dev The part of a tenant's balance that no validated, unsettled operation has reserved.
    function _unreserved(uint256 balance, uint256 reserved) private pure returns (uint256) {
        return Math.saturatingSub(balance, reserved);
    }

    // ---------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------

    event TenantRegistered(bytes16 indexed tenantId, address indexed withdrawAddress, string slug);
    event TenantWithdrawAddressChanged(bytes16 indexed tenantId, address oldAddress, address newAddress);
    event TenantEnabledChanged(bytes16 indexed tenantId, bool enabled, address indexed actor);
    event TenantFunded(bytes16 indexed tenantId, address indexed from, uint256 amount, uint256 deficitCleared, uint256 newBalance);
    event TenantWithdrawn(bytes16 indexed tenantId, address indexed to, uint256 amount, uint256 newBalance);
    event Sponsored(
        bytes16 indexed tenantId,
        address indexed sender,
        bytes32 indexed userOpHash,
        uint256 gasCostWei,
        uint256 feeWei,
        uint256 overheadWei,
        uint256 newBalance,
        bool success
    );
    event SponsorshipDeficit(bytes16 indexed tenantId, bytes32 indexed userOpHash, uint256 shortfallWei, uint256 totalDeficitWei);
    event FeesAccrued(bytes16 indexed tenantId, uint256 amount, uint256 newTreasury);
    event FeesWithdrawn(address indexed to, uint256 amount, uint256 newTreasury);
    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
    event FeeChanged(uint128 oldFeeWei, uint128 newFeeWei);
    event TenantFeeChanged(bytes16 indexed tenantId, bool hasOverride, uint128 feeWei);
    event ParamChanged(string indexed name, uint256 oldValue, uint256 newValue);

    // ---------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------

    error NotEntryPoint();
    error PaymasterPaused();
    error UnknownTenant(bytes16 tenantId);
    error TenantAlreadyRegistered(bytes16 tenantId);
    error TenantDisabled(bytes16 tenantId);
    error BadPaymasterData();
    error UnauthorisedSigner(address signer);
    error InsufficientTenantBalance(bytes16 tenantId, uint256 required, uint256 available);
    error TenantInDeficit(bytes16 tenantId, uint256 deficit);
    error FeeAboveConfigured(bytes16 tenantId, uint128 authorisedFee, uint128 configuredFee);
    error PostOpGasLimitTooLow(uint256 postOpGasLimit, uint256 minimum);
    error NotWithdrawAddress(bytes16 tenantId, address caller);
    error ExceedsTreasury(uint256 requested, uint256 available);
    error ZeroAddress();
    error ZeroAmount();
    error DirectTransferNotAllowed();
    error PenaltyBpsTooHigh(uint16 penaltyBps);
    error PenaltyBpsTooLow(uint16 penaltyBps);
    error PostOpGasAllowanceOutOfRange(uint32 gasUnits);
    error AlreadySigner(address signer);
    error NotASigner(address signer);

    // ---------------------------------------------------------------------------------------
    // Construction and initialisation
    // ---------------------------------------------------------------------------------------

    /// @dev The implementation takes no constructor arguments, so its bytecode is identical across
    ///      deployments (D10). All configuration is set by `initialize`.
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialises the proxy. Called once, in the same transaction as the proxy deploy, by
    ///         CreateX's `deployCreate3AndInit` — see §4.2 of the specification for why.
    /// @param entryPoint_         EntryPoint this paymaster is bound to.
    /// @param roleAdmin           Sole `ROLE_ADMIN` holder. A `TimelockController` in production.
    /// @param defaultFeeWei_      Deployment-wide platform fee per sponsored operation.
    /// @param postOpGasAllowance_ Gas units charged for the settlement step's own gas.
    /// @param penaltyBps_         Basis points of the execution gas limits charged as a bound on
    ///                            the EntryPoint's unused-gas penalty (1000 = its 10%).
    function initialize(
        address entryPoint_,
        address roleAdmin,
        uint128 defaultFeeWei_,
        uint32 postOpGasAllowance_,
        uint16 penaltyBps_
    ) external initializer {
        if (entryPoint_ == address(0) || roleAdmin == address(0)) revert ZeroAddress();
        _checkPenaltyBps(penaltyBps_);
        _checkPostOpGasAllowance(postOpGasAllowance_);

        __AccessControlEnumerable_init();
        __Pausable_init();
        __EIP712_init('GianoPaymaster', '1');
        __UUPSUpgradeable_init();

        PaymasterStorage storage $ = _s();
        $.entryPoint = IEntryPoint(entryPoint_);
        $.defaultFeeWei = defaultFeeWei_;
        $.postOpGasAllowance = postOpGasAllowance_;
        $.penaltyBps = penaltyBps_;

        // Every role is administered by ROLE_ADMIN, which administers itself. DEFAULT_ADMIN_ROLE
        // is never granted, so there is no account that can grant itself a role without going
        // through ROLE_ADMIN's own constraints (R-46).
        _setRoleAdmin(ROLE_ADMIN, ROLE_ADMIN);
        _setRoleAdmin(SIGNER_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(FEE_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(FEE_COLLECTOR_ROLE, ROLE_ADMIN);
        _setRoleAdmin(STAKE_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(TENANT_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(WITHDRAW_ADDRESS_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(PARAM_ADMIN_ROLE, ROLE_ADMIN);
        _setRoleAdmin(PAUSER_ROLE, ROLE_ADMIN);
        _setRoleAdmin(UPGRADER_ROLE, ROLE_ADMIN);

        _grantRole(ROLE_ADMIN, roleAdmin);
    }

    // ---------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------

    function entryPoint() public view returns (IEntryPoint) {
        return _s().entryPoint;
    }

    function treasury() public view returns (uint256) {
        return _s().treasury;
    }

    function defaultFeeWei() public view returns (uint128) {
        return _s().defaultFeeWei;
    }

    function postOpGasAllowance() public view returns (uint32) {
        return _s().postOpGasAllowance;
    }

    function penaltyBps() public view returns (uint16) {
        return _s().penaltyBps;
    }

    function getTenant(bytes16 tenantId) external view returns (Tenant memory) {
        return _s().tenants[tenantId];
    }

    /// @notice The number of registered tenants. Pair with {tenantIdAt} or {getTenants} to page the
    ///         roster when it is too large to return in one call.
    function tenantCount() external view returns (uint256) {
        return _s().tenantIds.length();
    }

    /// @notice The tenant id at `index` in the roster. Order is insertion order until a future
    ///         removal (none exists today) would swap the last entry into a freed slot.
    function tenantIdAt(uint256 index) external view returns (bytes16) {
        return bytes16(_s().tenantIds.at(index));
    }

    /// @notice Every registered tenant id, for an admin overview read straight from the chain with
    ///         no `TenantRegistered` log scan and no backend. Cheap: ids only, no per-tenant record.
    ///         For a very large roster prefer the paginated {getTenants}.
    function getTenantIds() external view returns (bytes16[] memory ids) {
        bytes32[] memory raw = _s().tenantIds.values();
        ids = new bytes16[](raw.length);
        for (uint256 i = 0; i < raw.length; i++) {
            ids[i] = bytes16(raw[i]);
        }
    }

    /// @notice A page of the roster with each tenant's full accounting record, so a dashboard can
    ///         read every balance, deficit and setting in a single call. `count` is clamped to what
    ///         remains after `start`; a `start` at or past the end returns empty arrays. `ids[i]`
    ///         corresponds to `records[i]`. Sum `records[i].balance` and compare against {treasury}
    ///         and {getDeposit} to check the solvency invariant from the client.
    function getTenants(uint256 start, uint256 count) external view returns (bytes16[] memory ids, Tenant[] memory records) {
        PaymasterStorage storage $ = _s();
        uint256 total = $.tenantIds.length();
        if (start >= total) return (new bytes16[](0), new Tenant[](0));

        uint256 available = total - start;
        if (count > available) count = available;

        ids = new bytes16[](count);
        records = new Tenant[](count);
        for (uint256 i = 0; i < count; i++) {
            bytes16 id = bytes16($.tenantIds.at(start + i));
            ids[i] = id;
            records[i] = $.tenants[id];
        }
    }

    /// @notice The fee in force for a tenant: its override if it has one, otherwise the default.
    function feeFor(bytes16 tenantId) public view returns (uint128) {
        PaymasterStorage storage $ = _s();
        Tenant storage t = $.tenants[tenantId];
        return t.hasFeeOverride ? t.feeWeiOverride : $.defaultFeeWei;
    }

    function isSigner(address signer) external view returns (bool) {
        return _s().signers.contains(signer);
    }

    function signerCount() external view returns (uint256) {
        return _s().signers.length();
    }

    function signerAt(uint256 index) external view returns (address) {
        return _s().signers.at(index);
    }

    /// @notice The whole authorised signer set, for `giano-doctor` and role review (R-55).
    function getSigners() external view returns (address[] memory) {
        return _s().signers.values();
    }

    /// @notice This paymaster's deposit at the EntryPoint — the right-hand side of the invariant.
    function getDeposit() external view returns (uint256) {
        return _s().entryPoint.balanceOf(address(this));
    }

    // ---------------------------------------------------------------------------------------
    // Tenant administration
    // ---------------------------------------------------------------------------------------

    /// @notice Registers a tenant. `slug` is emitted, not stored: it exists so the on-chain record
    ///         can be read against the backend's tenant table without a side channel.
    function registerTenant(bytes16 tenantId, address withdrawAddress, string calldata slug) external onlyRole(TENANT_ADMIN_ROLE) {
        if (tenantId == bytes16(0)) revert UnknownTenant(tenantId);
        if (withdrawAddress == address(0)) revert ZeroAddress();
        Tenant storage t = _s().tenants[tenantId];
        if (t.registered) revert TenantAlreadyRegistered(tenantId);

        t.registered = true;
        t.enabled = true;
        t.withdrawAddress = withdrawAddress;
        // Never removed once added — there is no de-registration — so the set is the permanent,
        // enumerable roster. The `registered` guard above already rejects duplicates, so the add
        // always inserts a new id here.
        _s().tenantIds.add(bytes32(tenantId));

        emit TenantRegistered(tenantId, withdrawAddress, slug);
    }

    /// @notice Redirects where a tenant's balance can be withdrawn to. Held by the timelock in
    ///         production, so a change is public for the whole delay before it can take effect.
    function setTenantWithdrawAddress(bytes16 tenantId, address withdrawAddress) external onlyRole(WITHDRAW_ADDRESS_ADMIN_ROLE) {
        if (withdrawAddress == address(0)) revert ZeroAddress();
        Tenant storage t = _requireTenant(tenantId);
        address old = t.withdrawAddress;
        t.withdrawAddress = withdrawAddress;
        emit TenantWithdrawAddressChanged(tenantId, old, withdrawAddress);
    }

    function setTenantEnabled(bytes16 tenantId, bool enabled) external onlyRole(TENANT_ADMIN_ROLE) {
        Tenant storage t = _requireTenant(tenantId);
        t.enabled = enabled;
        emit TenantEnabledChanged(tenantId, enabled, _msgSender());
    }

    // ---------------------------------------------------------------------------------------
    // Funding and withdrawal
    // ---------------------------------------------------------------------------------------

    /// @notice The only way funds enter this contract. Reverts for an unregistered tenant, so
    ///         money can never arrive un-attributed (R-30). Any outstanding deficit is cleared
    ///         first, which is what un-blocks that tenant's authorisations (§7.5).
    function depositFor(bytes16 tenantId) external payable {
        if (msg.value == 0) revert ZeroAmount();
        Tenant storage t = _requireTenant(tenantId);

        uint256 remaining = msg.value;
        uint256 deficitCleared = 0;
        if (t.deficit > 0) {
            deficitCleared = t.deficit <= remaining ? t.deficit : remaining;
            t.deficit = SafeCast.toUint128(t.deficit - deficitCleared);
            remaining -= deficitCleared;
        }
        t.balance = SafeCast.toUint128(uint256(t.balance) + remaining);

        // The deposit is credited with the full value, including the part that cleared a deficit:
        // that part is repaying the pooled deposit for a shortfall it already absorbed.
        _s().entryPoint.depositTo{value: msg.value}(address(this));

        emit TenantFunded(tenantId, _msgSender(), msg.value, deficitCleared, t.balance);
    }

    /// @notice A bare transfer carries no tenant, and silently pooling it would break attribution.
    receive() external payable {
        revert DirectTransferNotAllowed();
    }

    /// @notice Withdraws a tenant's unspent balance. Callable only by that tenant's registered
    ///         withdrawal address — no role defined by this contract can reach it (R-33, R-48) —
    ///         and deliberately available while paused, because a pause must not trap funds (R-53).
    ///         Inside a bundle, the charges reserved for the tenant's validated but unsettled
    ///         operations are not withdrawable: the EntryPoint has already taken their prefund
    ///         from the shared deposit.
    function withdrawTenant(bytes16 tenantId, uint256 amount, address to) external {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        Tenant storage t = _requireTenant(tenantId);
        if (_msgSender() != t.withdrawAddress) revert NotWithdrawAddress(tenantId, _msgSender());
        uint256 available = _unreserved(t.balance, _inFlight(tenantId).tload());
        if (amount > available) revert InsufficientTenantBalance(tenantId, amount, available);

        // Ledger first, deposit second: the invariant holds at every observable point.
        t.balance = SafeCast.toUint128(uint256(t.balance) - amount);
        _s().entryPoint.withdrawTo(payable(to), amount);

        emit TenantWithdrawn(tenantId, to, amount, t.balance);
    }

    /// @notice Withdraws accrued platform fees, capped at what has accrued. The cap is what makes
    ///         R-33 true: without it this path would reach tenant funds.
    function withdrawFees(address to, uint256 amount) external onlyRole(FEE_COLLECTOR_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        PaymasterStorage storage $ = _s();
        if (amount > $.treasury) revert ExceedsTreasury(amount, $.treasury);

        $.treasury -= amount;
        $.entryPoint.withdrawTo(payable(to), amount);

        emit FeesWithdrawn(to, amount, $.treasury);
    }

    // ---------------------------------------------------------------------------------------
    // Stake administration
    // ---------------------------------------------------------------------------------------

    function addStake(uint32 unstakeDelaySec) external payable onlyRole(STAKE_ADMIN_ROLE) {
        _s().entryPoint.addStake{value: msg.value}(unstakeDelaySec);
    }

    function unlockStake() external onlyRole(STAKE_ADMIN_ROLE) {
        _s().entryPoint.unlockStake();
    }

    function withdrawStake(address payable to) external onlyRole(STAKE_ADMIN_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        _s().entryPoint.withdrawStake(to);
    }

    // ---------------------------------------------------------------------------------------
    // Signer, fee and parameter administration
    // ---------------------------------------------------------------------------------------

    function addSigner(address signer) external onlyRole(SIGNER_ADMIN_ROLE) {
        if (signer == address(0)) revert ZeroAddress();
        if (!_s().signers.add(signer)) revert AlreadySigner(signer);
        emit SignerAdded(signer);
    }

    function removeSigner(address signer) external onlyRole(SIGNER_ADMIN_ROLE) {
        if (!_s().signers.remove(signer)) revert NotASigner(signer);
        emit SignerRemoved(signer);
    }

    function setDefaultFee(uint128 feeWei) external onlyRole(FEE_ADMIN_ROLE) {
        PaymasterStorage storage $ = _s();
        uint128 old = $.defaultFeeWei;
        $.defaultFeeWei = feeWei;
        emit FeeChanged(old, feeWei);
    }

    function setTenantFee(bytes16 tenantId, bool hasOverride, uint128 feeWei) external onlyRole(FEE_ADMIN_ROLE) {
        Tenant storage t = _requireTenant(tenantId);
        t.hasFeeOverride = hasOverride;
        t.feeWeiOverride = hasOverride ? feeWei : 0;
        emit TenantFeeChanged(tenantId, hasOverride, t.feeWeiOverride);
    }

    function setPostOpGasAllowance(uint32 gasUnits) external onlyRole(PARAM_ADMIN_ROLE) {
        _checkPostOpGasAllowance(gasUnits);
        PaymasterStorage storage $ = _s();
        uint32 old = $.postOpGasAllowance;
        $.postOpGasAllowance = gasUnits;
        emit ParamChanged('postOpGasAllowance', old, gasUnits);
    }

    function setPenaltyBps(uint16 bps) external onlyRole(PARAM_ADMIN_ROLE) {
        _checkPenaltyBps(bps);
        PaymasterStorage storage $ = _s();
        uint16 old = $.penaltyBps;
        $.penaltyBps = bps;
        emit ParamChanged('penaltyBps', old, bps);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    // ---------------------------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------------------------

    /// @inheritdoc IPaymaster
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 maxCost
    ) external returns (bytes memory context, uint256 validationData) {
        PaymasterStorage storage $ = _s();
        if (msg.sender != address($.entryPoint)) revert NotEntryPoint();
        if (paused()) revert PaymasterPaused();

        bytes calldata pmData = userOp.paymasterAndData[UserOperationLib.PAYMASTER_DATA_OFFSET:];
        Authorisation memory auth = _decodeAuthorisation(pmData);

        // Settlement is where the tenant pays. Too little gas for it, and the EntryPoint takes the
        // gas from the deposit without the tenant being charged (see MIN_POST_OP_GAS_LIMIT).
        uint256 postOpGasLimit = userOp.unpackPostOpGasLimit();
        if (postOpGasLimit < MIN_POST_OP_GAS_LIMIT) revert PostOpGasLimitTooLow(postOpGasLimit, MIN_POST_OP_GAS_LIMIT);

        Tenant storage t = $.tenants[auth.tenantId];
        if (!t.registered) revert UnknownTenant(auth.tenantId);
        if (!t.enabled) revert TenantDisabled(auth.tenantId);

        // The cheap set lookup first: a revoked key never reaches the cryptography.
        if (!$.signers.contains(auth.signer)) revert UnauthorisedSigner(auth.signer);

        bytes32 digest = _authorisationDigest(userOp, auth);
        bytes memory signature = pmData[OFFSET_SIGNATURE:];
        // Sponsorship authorisations are ECDSA-only. Never inspect or call the signer:
        // safe-mode bundlers forbid accessing an address without deployed code.
        (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecover(digest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != auth.signer) {
            // A bad signature is the one condition the bundler must read as an invalid operation
            // rather than a paymaster fault, so it is returned rather than reverted.
            return ('', SIG_VALIDATION_FAILED);
        }

        if (t.deficit > 0) revert TenantInDeficit(auth.tenantId, t.deficit);

        // The signed fee may be lower than the configured fee but never higher. The configured fee
        // sits behind the timelock; the signer set does not, so a signing key alone must not be able
        // to raise what a tenant pays.
        uint128 configuredFee = feeFor(auth.tenantId);
        if (auth.feeWei > configuredFee) revert FeeAboveConfigured(auth.tenantId, auth.feeWei, configuredFee);

        uint256 executionGasLimit = userOp.unpackCallGasLimit() + postOpGasLimit;
        uint256 requiredCharge = maxCost + auth.feeWei + _overheadWei(userOp.unpackMaxFeePerGas(), executionGasLimit);

        // Earlier operations of this tenant in the same bundle are validated but not yet settled.
        // Their reservations come off the balance first, and this charge is reserved until settled.
        TransientSlot.Uint256Slot inFlight = _inFlight(auth.tenantId);
        uint256 reserved = inFlight.tload();
        uint256 available = _unreserved(t.balance, reserved);
        if (requiredCharge > available) revert InsufficientTenantBalance(auth.tenantId, requiredCharge, available);
        inFlight.tstore(reserved + requiredCharge);

        return (
            abi.encode(auth.tenantId, auth.feeWei, executionGasLimit, userOp.sender, userOpHash, requiredCharge),
            _packValidationData(false, auth.validUntil, auth.validAfter)
        );
    }

    // ---------------------------------------------------------------------------------------
    // Settlement
    // ---------------------------------------------------------------------------------------

    /// @inheritdoc IPaymaster
    ///
    /// @dev Never reverts on a shortfall. By the time this runs the operation has executed and the
    ///      deposit has already paid, so refusing to settle would revert work the network has
    ///      charged for. Clamping and recording an explicit deficit is the only safe behaviour
    ///      (R-35), and a tenant carrying one cannot authorise again until it funds.
    function postOp(PostOpMode mode, bytes calldata context, uint256 actualGasCost, uint256 actualUserOpFeePerGas) external {
        if (msg.sender != address(_s().entryPoint)) revert NotEntryPoint();
        _settle(abi.decode(context, (SettlementContext)), mode == PostOpMode.opSucceeded, actualGasCost, actualUserOpFeePerGas);
    }

    /// @dev The whole of the accounting, in one place: gas and overhead leave the ledger mirroring
    ///      the money that left the deposit, the fee moves from the tenant to the treasury, and
    ///      anything the balance could not cover becomes an explicit, alerted deficit.
    function _settle(SettlementContext memory c, bool success, uint256 actualGasCost, uint256 actualUserOpFeePerGas) internal {
        PaymasterStorage storage $ = _s();
        Tenant storage t = $.tenants[c.tenantId];

        // Release this operation's reservation. Saturating, because settlement must never revert.
        TransientSlot.Uint256Slot inFlight = _inFlight(c.tenantId);
        inFlight.tstore(Math.saturatingSub(inFlight.tload(), c.reservedWei));

        uint256 overheadWei = _overheadWei(actualUserOpFeePerGas, c.executionGasLimit);
        uint256 owed = actualGasCost + overheadWei;
        uint256 balance = t.balance;

        // Gas and overhead first: they mirror money that has already left the deposit. The fee is
        // taken from whatever remains, and only the part actually taken reaches the treasury.
        uint256 gasTaken = owed <= balance ? owed : balance;
        balance -= gasTaken;
        uint256 feeTaken = c.feeWei <= balance ? c.feeWei : balance;
        balance -= feeTaken;
        uint256 shortfall = (owed - gasTaken) + (c.feeWei - feeTaken);

        t.balance = SafeCast.toUint128(balance);
        if (feeTaken > 0) {
            $.treasury += feeTaken;
            emit FeesAccrued(c.tenantId, feeTaken, $.treasury);
        }
        if (shortfall > 0) {
            t.deficit = SafeCast.toUint128(uint256(t.deficit) + shortfall);
            emit SponsorshipDeficit(c.tenantId, c.userOpHash, shortfall, t.deficit);
        }

        _emitSponsored(
            Settled({
                tenantId: c.tenantId,
                sender: c.sender,
                userOpHash: c.userOpHash,
                gasCostWei: actualGasCost,
                feeWei: feeTaken,
                overheadWei: overheadWei,
                newBalance: balance,
                success: success
            })
        );
    }

    /// @dev `Sponsored` carries eight fields — R-43 wants gas, fee and overhead separately visible
    ///      — which is one stack slot too many to emit inline. Emitting from a memory struct keeps
    ///      the event complete without forcing the whole repository's test build onto `viaIR`.
    function _emitSponsored(Settled memory e) private {
        emit Sponsored(e.tenantId, e.sender, e.userOpHash, e.gasCostWei, e.feeWei, e.overheadWei, e.newBalance, e.success);
    }

    // ---------------------------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------------------------

    /// @dev A strict upper bound on the network costs that fall outside `actualGasCost`: this
    ///      function's own gas, plus the EntryPoint's penalty, charged against the whole execution
    ///      gas limit even though the EntryPoint levies it only on the unused part. Charging the
    ///      bound is what keeps the ledger falling at least as fast as the deposit (D1, R-41).
    function _overheadWei(uint256 feePerGas, uint256 executionGasLimit) internal view returns (uint256) {
        PaymasterStorage storage $ = _s();
        return feePerGas * (uint256($.postOpGasAllowance) + (executionGasLimit * $.penaltyBps) / 10_000);
    }

    /// @dev The bounds `initialize` and `setPenaltyBps` both enforce.
    function _checkPenaltyBps(uint16 bps) internal pure {
        if (bps > MAX_PENALTY_BPS) revert PenaltyBpsTooHigh(bps);
        if (bps < MIN_PENALTY_BPS) revert PenaltyBpsTooLow(bps);
    }

    /// @dev The bounds `initialize` and `setPostOpGasAllowance` both enforce.
    function _checkPostOpGasAllowance(uint32 gasUnits) internal pure {
        if (gasUnits < MIN_POST_OP_GAS_ALLOWANCE || gasUnits > MAX_POST_OP_GAS_ALLOWANCE) revert PostOpGasAllowanceOutOfRange(gasUnits);
    }

    /// @dev Parses the authorisation header the sponsorship service placed in `paymasterData`.
    function _decodeAuthorisation(bytes calldata pmData) internal pure returns (Authorisation memory auth) {
        if (pmData.length < MIN_PAYMASTER_DATA_LENGTH || uint8(pmData[0]) != PAYMASTER_DATA_VERSION) revert BadPaymasterData();
        auth.tenantId = bytes16(pmData[OFFSET_TENANT_ID:OFFSET_VALID_UNTIL]);
        auth.validUntil = uint48(bytes6(pmData[OFFSET_VALID_UNTIL:OFFSET_VALID_AFTER]));
        auth.validAfter = uint48(bytes6(pmData[OFFSET_VALID_AFTER:OFFSET_FEE_WEI]));
        auth.feeWei = uint128(bytes16(pmData[OFFSET_FEE_WEI:OFFSET_SIGNER]));
        auth.signer = address(bytes20(pmData[OFFSET_SIGNER:OFFSET_SIGNATURE]));
    }

    /// @dev The EIP-712 digest the Giano backend signed. It deliberately covers everything that
    ///      determines the operation's cost and intent — and the tenant that pays — but not the
    ///      account signature, which is applied afterwards over the whole operation including
    ///      this authorisation. Neither signature can be altered without invalidating the other.
    function _authorisationDigest(PackedUserOperation calldata userOp, Authorisation memory auth) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                SPONSORSHIP_AUTHORISATION_TYPEHASH,
                userOp.sender,
                userOp.nonce,
                keccak256(userOp.initCode),
                keccak256(userOp.callData),
                userOp.accountGasLimits,
                userOp.preVerificationGas,
                userOp.gasFees,
                userOp.unpackPaymasterVerificationGasLimit(),
                userOp.unpackPostOpGasLimit(),
                auth.tenantId,
                auth.validUntil,
                auth.validAfter,
                auth.feeWei
            )
        );
        return _hashTypedDataV4(structHash);
    }

    function _requireTenant(bytes16 tenantId) internal view returns (Tenant storage t) {
        t = _s().tenants[tenantId];
        if (!t.registered) revert UnknownTenant(tenantId);
    }

    /// @dev The one power that can override the custody guarantee (D14). Held by the timelock, so
    ///      every upgrade is queued publicly and executable only after the published delay.
    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}
}
