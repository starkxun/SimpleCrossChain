// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "openzeppelin-contracts/token/ERC20/ERC20.sol";
import {Ownable} from "openzeppelin-contracts/access/Ownable.sol";

/// @title BridgeToken
/// @notice 目标链上的"包装资产"(wrapped token)，代表锁在源链金库里的真实资产。
/// @dev mint/burn 权限只属于 RemoteBridge 合约。
///      审计要点：这里的 owner 应该是 RemoteBridge 合约地址而不是 EOA，
///      如果 owner 权限管理不当（比如 owner 私钥泄露、或者 owner 可以被任意转移），
///      攻击者就能无限 mint 包装资产 —— 这是历史上多起跨链桥事件（如 2022 年某些桥被"无中生有"铸币）
///      的根本原因之一。
contract BridgeToken is ERC20, Ownable {
    constructor(string memory name_, string memory symbol_) ERC20(name_, symbol_) Ownable(msg.sender) {}

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }

    function burnFrom(address from, uint256 amount) external onlyOwner {
        _burn(from, amount);
    }
}
