// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Permit {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @notice Intentionally vulnerable contract illustrating signature, permit, and token accounting bugs.
contract VulnerableVault {
    IERC20Permit public immutable token;
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor(address _token) {
        token = IERC20Permit(_token);
    }

    function depositWithPermit(
        address from,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        token.permit(from, address(this), amount, deadline, v, r, s);
        token.transferFrom(from, address(this), amount);
        balances[msg.sender] += amount;
    }

    function claimSigned(bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 amount) external {
        bytes32 hash = keccak256(abi.encode(msg.sender, amount));
        require(hash == digest, "bad digest");
        address signer = ecrecover(hash, v, r, s);
        require(signer == msg.sender, "invalid sig");
        token.transfer(msg.sender, amount);
        balances[msg.sender] -= amount;
    }

    function previewShares(uint256 assets) external view returns (uint256) {
        uint256 totalAssets = token.balanceOf(address(this));
        return totalSupply == 0 ? assets : (assets * totalSupply) / totalAssets;
    }
}
