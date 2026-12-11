// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ERC20} from '@openzeppelin/contracts/token/ERC20/ERC20.sol';

/// @title Demo Dollar (test fixture)
/// @notice A 6-decimal ERC-20 anyone can mint, for the reference app's balances and escrows.
contract DemoDollar is ERC20 {
    constructor() ERC20('Demo Dollar', 'dUSD') {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
