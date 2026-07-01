// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "openzeppelin-contracts/utils/ReentrancyGuard.sol";
import {BaseBridge} from "./BaseBridge.sol";
import {BridgeToken} from "./BridgeToken.sol";

/// @title RemoteBridge
/// @notice 部署在"目标链"(比如 BSC) 上：凭验证人门限签名铸造包装资产；
///         用户想把资产桥回源链时，先在这里销毁包装资产，再由源链的 HomeBridge 解锁真实资产。
contract RemoteBridge is BaseBridge, ReentrancyGuard {
    BridgeToken public immutable wrappedToken;
    uint256 public nonce;

    event Minted(bytes32 indexed messageHash, address indexed recipient, uint256 amount);
    event BurnRequested(
        uint256 indexed nonce,
        uint256 srcChainId,
        uint256 dstChainId,
        address dstBridge,
        address indexed sender,
        address indexed recipient,
        uint256 amount
    );

    error ZeroAmount();
    error InvalidRecipient();

    constructor(address wrappedToken_, address[] memory initialValidators, uint256 initialThreshold)
        BaseBridge("RemoteBridge", initialValidators, initialThreshold)
    {
        wrappedToken = BridgeToken(wrappedToken_);
    }

    /// @notice 凭验证人门限签名，为用户铸造包装资产。
    function mint(Message calldata message, bytes[] calldata signatures) external nonReentrant {
        bytes32 messageHash = _verifyAndConsume(message, signatures);
        wrappedToken.mint(message.recipient, message.amount);
        emit Minted(messageHash, message.recipient, message.amount);
    }

    /// @notice 用户销毁包装资产，触发源链解锁流程。
    /// @dev 这里直接调用 wrappedToken.burnFrom，要求用户已经把包装资产的"操作权限"留给桥合约，
    ///      因为 BridgeToken.burnFrom 的权限是 onlyOwner(=RemoteBridge)，不需要用户先 approve。
    ///      如果你审计的协议改成了标准的 ERC20Burnable + allowance 模式，要额外注意 approve 被抢跑
    ///      (front-run) 或者 allowance 没有清零导致的重复销毁问题。
    function burn(uint256 amount, address recipient, uint256 dstChainId, address dstBridge) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        if (recipient == address(0)) revert InvalidRecipient();

        uint256 currentNonce = nonce++;
        wrappedToken.burnFrom(msg.sender, amount);

        emit BurnRequested(currentNonce, block.chainid, dstChainId, dstBridge, msg.sender, recipient, amount);
    }
}
