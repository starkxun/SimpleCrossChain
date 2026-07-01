# bridge-lab —— 跨链桥（Lock & Mint）学习项目

一个用于**审计前学习**的简化跨链桥实现，用 Foundry 编写。目标不是做一个能上线的产品，
而是把"典型 Lock & Mint 跨链桥"里最关键、也最容易出安全问题的几个设计点，
用尽量少的代码原原本本地展现出来，方便你在读真实协议（LayerZero / Wormhole / Multichain 风格的桥）
源码之前先建立一个可对照的心智模型。

## 架构

```
源链 (HomeBridge)                    目标链 (RemoteBridge)
┌─────────────────┐                 ┌──────────────────┐
│  真实资产 (USDC)  │   lock()        │   包装资产 (wUSDC)  │
│      Vault       │ ───────────────>│    mint/burn      │
│  HomeBridge.sol   │  <-- relayer -- │  RemoteBridge.sol  │
│                   │   unlock()      │                    │
└─────────────────┘  <── 签名消息 ──── └──────────────────┘
```

- **HomeBridge**：用户 `lock()` 真实资产，等目标链验证人观察到事件后铸造包装资产；
  用户在目标链 `burn()` 包装资产后，凭验证人门限签名在这里 `unlock()` 取回真实资产。
- **RemoteBridge**：凭验证人门限签名 `mint()` 包装资产；用户 `burn()` 包装资产触发桥回源链。
- **BaseBridge**：两边共用的核心——验证人集合管理 + EIP-712 消息哈希 + 门限签名验证 + 防重放。
- 链下的 relayer / validator 网络本项目里**没有实现**（也不该由智能合约实现），
  测试里用 `vm.sign` 直接模拟"验证人对消息签名"这一步，重点是链上合约如何验证这些签名。

## 目录结构

```
src/
  BaseBridge.sol     验证人集合 + 门限签名验证 + 防重放（核心，重点读这个）
  HomeBridge.sol      源链金库：lock / unlock
  RemoteBridge.sol    目标链：mint / burn
  BridgeToken.sol     包装资产 ERC20（mint/burn 权限 = RemoteBridge）
  MockERC20.sol       测试用的模拟底层资产
test/
  Bridge.t.sol        正常流程 + 4 个攻击场景测试
foundry.toml
```

## 本地运行

这个沙盒环境的网络出口白名单不包含 Foundry 安装脚本 / GitHub release 二进制下载地址，
所以我**没能在这里跑 `forge test`**，但已经用 solc 对 `src/` 下全部合约做了独立编译校验，
确认语法和类型层面没有问题。请在你本地环境跑：

```bash
forge install foundry-rs/forge-std --no-commit
forge install OpenZeppelin/openzeppelin-contracts --no-commit
forge test -vvv
```

如果 `forge install` 装的 OpenZeppelin 版本 tag 不是 v5.x，`Ownable(msg.sender)` 这种
v5 风格的构造函数写法需要相应调整（v4 的 `Ownable()` 不带参数）。

## 测试覆盖的场景 —— 对应真实事故

| 测试 | 验证的问题 | 真实世界的教训 |
|---|---|---|
| `test_FullRoundTrip` | 正常的锁定 → 铸造 → 销毁 → 解锁全流程 | —— |
| `test_RevertOnReplayAttack` | 同一条已执行消息不能被重复执行（`processedMessages`） | Poly Network 2021、多起"重复 relay"事故 |
| `test_RevertOnCrossChainReplay` | 消息必须绑定目标链 ID + 目标合约地址，不能跨链/跨合约重放 | Multichain / Anyswap 曾出现的跨链消息路由问题 |
| `test_RevertOnInsufficientValidSignatures` | 混入不在验证人集合里的"假签名"必须被过滤且不计入门限 | Ronin Bridge 2022（验证人私钥/权限被攻破导致伪造签名通过验证）——本项目只做到"合约层面拒绝非法签名人"，真正的验证人私钥安全属于链下问题 |
| `test_RevertOnDuplicateSignerCountingTwice` | 同一验证人不能对同一条消息重复计数来"刷"门限 | 多签合约的经典 bug 类型（不止跨链桥） |

## 审计真实跨链协议时，可以从这个 mental model 出发问的问题

读实际协议代码时，建议按下面的顺序去对照：

1. **消息结构**：链上验证的消息里到底绑定了哪些字段？有没有 `dstChainId`？
   有没有绑定目标合约地址？如果只签了 `(sender, recipient, amount)`，就要高度怀疑重放风险。
2. **验证逻辑在哪一层**：是像本项目这样链上合约直接验证门限签名（on-chain verification），
   还是依赖一个独立的 "Oracle/Relayer" 合约、或者乐观验证 + 挑战期（optimistic bridge，
   比如 Nomad 的模式）？不同模式的攻击面完全不同——Nomad 事件就是"信任根"初始化错误导致
   任意消息被认为已验证。
3. **验证人集合的治理**：谁能增删验证人、改门限？是 EOA、多签、还是 timelock + DAO？
   这一步权限设计缺陷本质上等价于"后门"。
4. **mint 权限的收口**：包装资产的 mint 函数除了桥合约还有没有别的地址能调用？
   有没有 mint 上限 / 总量守恒检查（`总铸造量 <= 总锁定量`）？
5. **底层资产的转账方式**：是否用了 `SafeERC20`？有没有考虑 fee-on-transfer / rebase 代币
   导致 `lock()` 记录的金额和实际到账金额不一致？
6. **重入面**：`unlock`/`mint` 这类外部转账函数是否有 `nonReentrant`，
   状态更新（标记 messageHash 已处理）是否严格发生在外部调用之前（Checks-Effects-Interactions）。
7. **链下组件**：relayer / validator 节点本身的实现和部署方式，虽然不在合约代码里，
   但历史上多起大额桥被盗（Ronin、Harmony Horizon）根源都在链下签名密钥管理，
   审计报告通常也需要覆盖这部分的架构描述（即使代码审计范围只包含合约）。

这个项目刻意保持"教科书式"的干净实现——真实协议里这些校验往往会因为升级、
多期迭代、跨团队交接而出现遗漏或被打了折扣，这正是审计要重点挖的地方。
