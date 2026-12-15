// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IERC20} from '@openzeppelin/contracts/token/ERC20/IERC20.sol';
import {SafeERC20} from '@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol';

/// @title Escrow (test fixture)
///
/// @notice One payment held between a payer and a receiver. The payer funds it, then releases it
///         to the receiver; the receiver can instead refund it to the payer. Both parties are
///         fixed when the escrow is opened, so it pays out to the same addresses whatever wallet
///         software controls them, which is what a wallet migration must preserve.
contract Escrow {
    using SafeERC20 for IERC20;

    enum State {
        None,
        Open,
        Funded,
        Released,
        Refunded
    }

    address public payer;
    address public receiver;
    IERC20 public token;
    uint256 public amount;
    State public state;

    event Funded(uint256 amount);
    event Released(address indexed receiver, uint256 amount);
    event Refunded(address indexed payer, uint256 amount);

    error AlreadyInitialized();
    error WrongState(State state);
    error NotAllowed(address caller);

    /// @notice Called once by the factory, on the clone it just created.
    function initialize(address payer_, address receiver_, IERC20 token_, uint256 amount_) external {
        if (state != State.None) revert AlreadyInitialized();
        payer = payer_;
        receiver = receiver_;
        token = token_;
        amount = amount_;
        state = State.Open;
    }

    /// @notice Pulls `amount` from the payer, who must have approved it.
    function fund() external {
        if (msg.sender != payer) revert NotAllowed(msg.sender);
        if (state != State.Open) revert WrongState(state);
        state = State.Funded;
        token.safeTransferFrom(payer, address(this), amount);
        emit Funded(amount);
    }

    /// @notice The payer pays the receiver.
    function release() external {
        if (msg.sender != payer) revert NotAllowed(msg.sender);
        if (state != State.Funded) revert WrongState(state);
        state = State.Released;
        token.safeTransfer(receiver, amount);
        emit Released(receiver, amount);
    }

    /// @notice The receiver returns the payment to the payer.
    function refund() external {
        if (msg.sender != receiver) revert NotAllowed(msg.sender);
        if (state != State.Funded) revert WrongState(state);
        state = State.Refunded;
        token.safeTransfer(payer, amount);
        emit Refunded(payer, amount);
    }
}
