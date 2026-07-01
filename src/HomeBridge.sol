// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "openzeppelin-contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "openzeppelin-contracts/utils/ReentrancyGuard.sol";
import {BaseBridge} from "./BaseBridge.sol";

/// @title HomeBridge
/// @notice 部署在"源链"(比如 Ethereum) 上的金库合约：
///         用户把真实资产锁进这个合约 -> 目标链上对应铸造包装资产；
///         用户在目标链销毁包装资产后 -> 这个合约把锁定的真实资产解锁还给用户。
/// @dev 这是最容易被攻击的一端，因为它直接持有"真金白银"。
///      审计时要特别关注：
///      1) lock() 有没有对 amount = 0、recipient = address(0) 做校验
///      2) unlock() 的资产转出必须严格依赖 BaseBridge 的门限签名验证结果
///      3) 用 SafeERC20 处理转账失败/返回值不规范的 ERC20（比如 USDT）
///      4) unlock 加 nonReentrant，防止恶意 ERC20（比如带 hook 的代币）在 transfer 回调中重入
contract HomeBridge is BaseBridge, ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable underlyingToken;
    uint256 public nonce;

    event Locked(
        uint256 indexed nonce,
        uint256 srcChainId,
        uint256 dstChainId,
        address dstBridge,
        address indexed sender,
        address indexed recipient,
        uint256 amount
    );
    event Unlocked(bytes32 indexed messageHash, address indexed recipient, uint256 amount);

    error ZeroAmount();
    error InvalidRecipient();

    constructor(address underlyingToken_, address[] memory initialValidators, uint256 initialThreshold)
        BaseBridge("HomeBridge", initialValidators, initialThreshold)
    {
        underlyingToken = IERC20(underlyingToken_);
    }

    /// @notice 用户在源链上锁定真实资产，等待目标链的验证人观察到事件后在目标链铸造包装资产。
    /// @dev dstChainId / dstBridge 由调用方传入并写进事件里，供链下 relayer 组装 Message；
    ///      真正决定资金能否在目标链被 mint 出来的，是链下验证人对这条事件签名的过程 —— 这一步不在链上，
    ///      审计真实协议时要单独去看验证人节点/relayer 的实现，链上合约只是"最后一道闸门"。
    function lock(uint256 amount, address recipient, uint256 dstChainId, address dstBridge) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        if (recipient == address(0)) revert InvalidRecipient();

        uint256 currentNonce = nonce++;

        // Checks-Effects-Interactions：状态已经在上面更新完（nonce 自增），最后再做外部转账
        underlyingToken.safeTransferFrom(msg.sender, address(this), amount);

        emit Locked(currentNonce, block.chainid, dstChainId, dstBridge, msg.sender, recipient, amount);
        // dstBridge 直接写进事件里，relayer 组装 Message 时就不需要额外维护"链下地址映射表"，
        // 减少了因为 relayer 配置错误导致资金被路由到错误桥合约的风险。
    }

    /// @notice 目标链上销毁包装资产后，凭验证人门限签名在源链解锁真实资产。
    function unlock(Message calldata message, bytes[] calldata signatures) external nonReentrant {
        bytes32 messageHash = _verifyAndConsume(message, signatures);
        underlyingToken.safeTransfer(message.recipient, message.amount);
        emit Unlocked(messageHash, message.recipient, message.amount);
    }
}
