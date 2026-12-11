// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IERC20} from '@openzeppelin/contracts/token/ERC20/IERC20.sol';
import {Clones} from '@openzeppelin/contracts/proxy/Clones.sol';
import {Escrow} from './Escrow.sol';

/// @title Escrow factory (test fixture)
/// @notice Opens escrows as minimal clones of one implementation. Only the operator, the reference
///         app's backend, opens them.
contract EscrowFactory {
    address public immutable implementation;
    address public immutable operator;

    event EscrowCreated(address indexed escrow, address indexed payer, address indexed receiver, uint256 amount);

    error NotOperator(address caller);

    constructor(address implementation_, address operator_) {
        implementation = implementation_;
        operator = operator_;
    }

    function createEscrow(address payer, address receiver, IERC20 token, uint256 amount) external returns (address escrow) {
        if (msg.sender != operator) revert NotOperator(msg.sender);
        escrow = Clones.clone(implementation);
        Escrow(escrow).initialize(payer, receiver, token, amount);
        emit EscrowCreated(escrow, payer, receiver, amount);
    }
}
