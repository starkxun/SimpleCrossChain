// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "openzeppelin-contracts/access/Ownable.sol";
import {ECDSA} from "openzeppelin-contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "openzeppelin-contracts/utils/cryptography/EIP712.sol";

/// @title BaseBridge
/// @notice 跨链桥公共逻辑：验证人集合(validator set) + 多签消息验证 + 防重放。
/// @dev 这是一个用于学习的简化实现，刻意把"跨链桥最容易出问题的地方"都写得很清楚：
///      1) 消息里必须绑定 dstChainId 和目标合约地址，否则会出现跨链 / 跨合约重放
///      2) 必须用 messageHash 记录"已处理"，否则同一条消息可以被重复执行（双花）
///      3) 验证人集合的增删改权限非常关键，这里用 Ownable 简化，真实协议通常需要
///         timelock + 多签甚至链上治理，不能是单个 EOA 说了算
///      4) 签名恢复要防止 signer = address(0)（无效签名）以及同一签名人重复计数
abstract contract BaseBridge is Ownable, EIP712 {
    using ECDSA for bytes32;

    /// @notice 跨链消息结构。字段设计直接决定了这个桥能不能被重放攻击。
    struct Message {
        uint256 nonce; // 消息唯一序号，仅用于人类可读 / 链下索引，真正防重放靠 messageHash
        uint256 srcChainId; // 消息来源链
        uint256 dstChainId; // 消息目标链 —— 必须校验 == block.chainid，否则可以跨链重放
        address dstBridge; // 目标桥合约地址 —— 必须校验 == address(this)，否则可以跨合约重放
        address sender; // 源链发起人
        address recipient; // 目标链接收人
        uint256 amount; // 金额
    }

    // messageHash => 是否已经被执行过
    mapping(bytes32 => bool) public processedMessages;

    // 当前生效的验证人集合
    mapping(address => bool) public isValidator;
    uint256 public validatorCount;
    uint256 public threshold; // 需要达到的最少有效签名数

    event ValidatorAdded(address indexed validator);
    event ValidatorRemoved(address indexed validator);
    event ThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);
    event MessageExecuted(bytes32 indexed messageHash, uint256 indexed nonce, address indexed recipient, uint256 amount);

    error ZeroAddress();
    error AlreadyProcessed(bytes32 messageHash);
    error WrongDestinationChain(uint256 expected, uint256 got);
    error WrongDestinationBridge(address expected, address got);
    error InvalidSignatureCount();
    error ThresholdNotMet(uint256 validCount, uint256 threshold);
    error ThresholdTooHigh();

    constructor(string memory eip712Name, address[] memory initialValidators, uint256 initialThreshold)
        Ownable(msg.sender)
        EIP712(eip712Name, "1")
    {
        for (uint256 i = 0; i < initialValidators.length; i++) {
            _addValidator(initialValidators[i]);
        }
        _setThreshold(initialThreshold);
    }

    // ---------------------------------------------------------------------
    // 验证人管理（真实项目里这里应该换成多签 / timelock，不应该是单点 owner）
    // ---------------------------------------------------------------------

    function addValidator(address validator) external onlyOwner {
        _addValidator(validator);
    }

    function removeValidator(address validator) external onlyOwner {
        require(isValidator[validator], "not a validator");
        isValidator[validator] = false;
        validatorCount -= 1;
        emit ValidatorRemoved(validator);
        // 移除验证人后要检查 threshold 是否仍然可达，避免桥被"锁死"
        if (threshold > validatorCount) revert ThresholdTooHigh();  // q - 这里没有具体例子，没明白 a - 移除验证人后需要满足数量不低于最少要求人数
    }

    function setThreshold(uint256 newThreshold) external onlyOwner {
        _setThreshold(newThreshold);
    }

    function _addValidator(address validator) internal {
        if (validator == address(0)) revert ZeroAddress();
        if (!isValidator[validator]) {
            isValidator[validator] = true;
            validatorCount += 1;
            emit ValidatorAdded(validator);
        }
    }

    function _setThreshold(uint256 newThreshold) internal {
        if (newThreshold == 0 || newThreshold > validatorCount) revert ThresholdTooHigh();
        emit ThresholdUpdated(threshold, newThreshold);
        threshold = newThreshold;
    }

    // ---------------------------------------------------------------------
    // 消息哈希 / 签名验证
    // ---------------------------------------------------------------------

    bytes32 private constant MESSAGE_TYPEHASH = keccak256(
        "Message(uint256 nonce,uint256 srcChainId,uint256 dstChainId,address dstBridge,address sender,address recipient,uint256 amount)"
    );

    /// @notice 计算消息的 EIP-712 哈希。用 EIP712 domain separator 把
    ///         (合约地址, chainId, 合约名) 都编码进签名里，这是防跨链/跨合约重放的关键一环，
    ///         即便 Message 结构体里也显式带了 dstChainId / dstBridge 做双重保险。
    function hashMessage(Message calldata message) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                MESSAGE_TYPEHASH,
                message.nonce,
                message.srcChainId,
                message.dstChainId,
                message.dstBridge,
                message.sender,
                message.recipient,
                message.amount
            )
        );
        return _hashTypedDataV4(structHash);
    }

    /// @dev 校验消息 + 门限签名，成功后把 messageHash 标记为已处理。
    ///      调用方（子合约）在校验通过后再执行 mint/unlock 等实际转账逻辑（Checks-Effects-Interactions）。
    function _verifyAndConsume(Message calldata message, bytes[] calldata signatures) internal returns (bytes32 messageHash) {
        if (message.dstChainId != block.chainid) revert WrongDestinationChain(block.chainid, message.dstChainId);
        if (message.dstBridge != address(this)) revert WrongDestinationBridge(address(this), message.dstBridge);

        messageHash = hashMessage(message);
        if (processedMessages[messageHash]) revert AlreadyProcessed(messageHash);

        if (signatures.length < threshold) revert InvalidSignatureCount();

        // 统计有效且不重复的验证人签名数量。
        // 用一个临时数组记录本次已经计数过的 signer，防止同一个验证人对同一条消息重复提交签名来"刷"门限。
        address[] memory seen = new address[](signatures.length);
        uint256 validCount;
        for (uint256 i = 0; i < signatures.length; i++) {
            address signer = ECDSA.recover(messageHash, signatures[i]);
            // ECDSA.recover 在签名格式非法时会直接 revert（OZ v5），
            // 这里额外防御一下 signer 不能是 0 地址、且必须在当前验证人集合里
            if (signer == address(0) || !isValidator[signer]) {
                continue;
            }
            bool duplicate;
            for (uint256 j = 0; j < validCount; j++) {
                if (seen[j] == signer) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            seen[validCount] = signer;
            validCount++;
        }

        if (validCount < threshold) revert ThresholdNotMet(validCount, threshold);

        // Effects：先标记已处理，再交给子合约做外部转账/铸造，防止重入 + 重放组合攻击
        processedMessages[messageHash] = true;
        emit MessageExecuted(messageHash, message.nonce, message.recipient, message.amount);
    }
}
