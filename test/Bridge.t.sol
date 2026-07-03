// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockERC20} from "../src/MockERC20.sol";
import {BridgeToken} from "../src/BridgeToken.sol";
import {HomeBridge} from "../src/HomeBridge.sol";
import {RemoteBridge} from "../src/RemoteBridge.sol";
import {BaseBridge} from "../src/BaseBridge.sol";

contract BridgeTest is Test {
    uint256 constant HOME_CHAIN_ID = 1; // 模拟 Ethereum
    uint256 constant REMOTE_CHAIN_ID = 56; // 模拟 BSC

    uint256 validator1Pk = 0xA11CE;
    uint256 validator2Pk = 0xB0B;
    uint256 validator3Pk = 0xC0FFEE; // 不在验证人集合里的"假验证人"
    address validator1;
    address validator2;
    address validator3;

    MockERC20 underlying;
    BridgeToken wrapped;
    HomeBridge home;
    RemoteBridge remote;

    address alice = makeAddr("alice");

    function setUp() public {
        validator1 = vm.addr(validator1Pk);
        validator2 = vm.addr(validator2Pk);
        validator3 = vm.addr(validator3Pk);

        address[] memory validators = new address[](2);
        validators[0] = validator1;
        validators[1] = validator2;

        underlying = new MockERC20("USD Coin", "USDC");
        wrapped = new BridgeToken("Wrapped USDC", "wUSDC");

        // 门限设为 2/2，模拟真实桥常见的多验证人多签模式
        home = new HomeBridge(address(underlying), validators, 2);
        remote = new RemoteBridge(address(wrapped), validators, 2);

        wrapped.transferOwnership(address(remote));

        underlying.mint(alice, 1_000 ether);
    }

    // ------------------------------------------------------------------
    // 正常流程：源链 lock -> 目标链 mint -> 目标链 burn -> 源链 unlock
    // ------------------------------------------------------------------
    function test_FullRoundTrip() public {
        vm.startPrank(alice);
        underlying.approve(address(home), 100 ether);
        home.lock(100 ether, alice, REMOTE_CHAIN_ID, address(remote));
        vm.stopPrank();

        assertEq(underlying.balanceOf(address(home)), 100 ether);

        // 目标链(remote, chainId=56)上执行 mint —— 合约会校验 dstChainId == block.chainid，
        // 所以这里必须把测试环境的 chainid 切换成目标链，模拟"消息在 BSC 上被执行"。
        vm.chainId(REMOTE_CHAIN_ID);

        // 模拟链下验证人观察到 Locked 事件后，组装消息并签名
        BaseBridge.Message memory mintMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: HOME_CHAIN_ID,
            dstChainId: REMOTE_CHAIN_ID,
            dstBridge: address(remote),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });
        bytes[] memory sigs = _sign(remote, mintMsg, _asArray(validator1Pk, validator2Pk));

        remote.mint(mintMsg, sigs);
        assertEq(wrapped.balanceOf(alice), 100 ether);

        // 用户把包装资产桥回源链
        vm.prank(alice);
        remote.burn(100 ether, alice, HOME_CHAIN_ID, address(home));
        assertEq(wrapped.balanceOf(alice), 0);

        // 回到源链(home, chainId=1)执行 unlock，同样要把 chainid 切回来。
        vm.chainId(HOME_CHAIN_ID);

        BaseBridge.Message memory unlockMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: REMOTE_CHAIN_ID,
            dstChainId: HOME_CHAIN_ID,
            dstBridge: address(home),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });
        bytes[] memory unlockSigs = _sign(home, unlockMsg, _asArray(validator1Pk, validator2Pk));

        home.unlock(unlockMsg, unlockSigs);
        assertEq(underlying.balanceOf(alice), 1_000 ether); // 完整走了一圈，余额应该还原
    }

    // ------------------------------------------------------------------
    // 攻击场景 1：同一条已执行消息被重放 —— 必须 revert
    // ------------------------------------------------------------------
    function test_RevertOnReplayAttack() public {
        vm.startPrank(alice);
        underlying.approve(address(home), 100 ether);
        home.lock(100 ether, alice, REMOTE_CHAIN_ID, address(remote));
        vm.stopPrank();

        // 目标链(remote, chainId=56)上执行 mint，切换到目标链 chainid。
        vm.chainId(REMOTE_CHAIN_ID);

        BaseBridge.Message memory mintMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: HOME_CHAIN_ID,
            dstChainId: REMOTE_CHAIN_ID,
            dstBridge: address(remote),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });
        bytes[] memory sigs = _sign(remote, mintMsg, _asArray(validator1Pk, validator2Pk));

        remote.mint(mintMsg, sigs);
        assertEq(wrapped.balanceOf(alice), 100 ether);

        // 攻击者截获了同一条消息 + 签名，尝试再 mint 一次
        vm.expectRevert();
        remote.mint(mintMsg, sigs);
    }

    // ------------------------------------------------------------------
    // 攻击场景 2：跨链重放 —— 把发给 chainId=56 的消息拿去目标 chainId=1 的桥上执行
    // ------------------------------------------------------------------
    function test_RevertOnCrossChainReplay() public {
        BaseBridge.Message memory mintMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: HOME_CHAIN_ID,
            dstChainId: REMOTE_CHAIN_ID, // 消息本来是发给 remote (chainId 56) 的
            dstBridge: address(remote),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });
        bytes[] memory sigs = _sign(remote, mintMsg, _asArray(validator1Pk, validator2Pk));

        // 如果合约没有校验 dstChainId == block.chainid，这里理论上可能被错误路由。
        // 在我们的实现里，home 合约的 chainid 也是 1（测试环境默认），
        // 所以关键校验点在于 dstBridge 地址不匹配 —— 消息签的是 remote，却想拿去 home 上执行。
        vm.expectRevert();
        home.unlock(mintMsg, sigs);
    }

    // ------------------------------------------------------------------
    // 攻击场景 3：签名门限不足 / 混入非验证人签名 —— 必须 revert
    // ------------------------------------------------------------------
    function test_RevertOnInsufficientValidSignatures() public {
        BaseBridge.Message memory mintMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: HOME_CHAIN_ID,
            dstChainId: REMOTE_CHAIN_ID,
            dstBridge: address(remote),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });

        // 只用 1 个真实验证人 + 1 个"假验证人"(validator3 不在集合里) 凑够 2 个签名，
        // 门限要求 2 个"有效"签名，假验证人的签名应该被过滤掉，导致有效签名数不足。
        bytes[] memory sigs = _sign(remote, mintMsg, _asArray(validator1Pk, validator3Pk));

        vm.expectRevert();
        remote.mint(mintMsg, sigs);
    }

    // ------------------------------------------------------------------
    // 攻击场景 4：同一个验证人对同一条消息重复签名，企图"刷"门限数量 —— 必须 revert
    // ------------------------------------------------------------------
    function test_RevertOnDuplicateSignerCountingTwice() public {
        BaseBridge.Message memory mintMsg = BaseBridge.Message({
            nonce: 0,
            srcChainId: HOME_CHAIN_ID,
            dstChainId: REMOTE_CHAIN_ID,
            dstBridge: address(remote),
            sender: alice,
            recipient: alice,
            amount: 100 ether
        });

        bytes[] memory sigs = _sign(remote, mintMsg, _asArray(validator1Pk, validator1Pk));

        vm.expectRevert();
        remote.mint(mintMsg, sigs);
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------
    function _asArray(uint256 a, uint256 b) internal pure returns (uint256[] memory arr) {
        arr = new uint256[](2);
        arr[0] = a;
        arr[1] = b;
    }
    
    // 模拟链下验证人签名，把一跨链消息变成 bytes[] signatures
    // 供 mitn/unlock 使用
    function _sign(BaseBridge bridge, BaseBridge.Message memory message, uint256[] memory signerPks)
        internal
        view
        returns (bytes[] memory signatures)
    {
        // 计算消息摘要
        bytes32 digest = bridge.hashMessage(
            BaseBridge.Message({
                nonce: message.nonce,
                srcChainId: message.srcChainId,
                dstChainId: message.dstChainId,
                dstBridge: message.dstBridge,
                sender: message.sender,
                recipient: message.recipient,
                amount: message.amount
            })
        );
        // 按签名人数创建数组
        signatures = new bytes[](signerPks.length);
        // 循环用每个私钥签同一个 digest
        for (uint256 i = 0; i < signerPks.length; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPks[i], digest);
            signatures[i] = abi.encodePacked(r, s, v);
        }
    }
}
