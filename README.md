# 跨链桥开发学习手册
> Solidity + Foundry 实战版 · 适用于安全研究与开发学习

---

## 目录

1. [核心概念](#1-核心概念)
2. [架构设计](#2-架构设计)
3. [必须熟记的代码模式](#3-必须熟记的代码模式)
4. [安全攻击面与防护](#4-安全攻击面与防护)
5. [Foundry 测试技巧](#5-foundry-测试技巧)
6. [真实漏洞案例](#6-真实漏洞案例)
7. [审计 Checklist](#7-审计-checklist)
8. [参考资源](#8-参考资源)

---

## 1. 核心概念

### 1.1 什么是跨链桥

跨链桥允许资产和消息在不同区块链之间转移。由于不同链的状态彼此独立，桥的核心问题是：**链A如何信任链B发生的事情？**

### 1.2 主流桥接模式对比

| 模式 | 原理 | 代表项目 | 风险等级 |
|------|------|---------|---------|
| **Lock & Mint** | 源链锁定 → 目标链铸造 wrapped token | Wormhole, Ronin | ⭐⭐⭐ |
| **Burn & Mint** | 源链销毁 → 目标链铸造（原生资产） | LayerZero OFT | ⭐⭐ |
| **流动性池** | 双链各有流动性，兑换而非锁定 | Hop, Across | ⭐⭐ |
| **原子交换** | 链下协商，无需信任第三方 | — | ⭐ |

### 1.3 信任模型

```
[用户] → [源链合约] → [Relayer/验证器] → [目标链合约] → [用户]
              ↑                ↑                  ↑
           智能合约          链下服务           智能合约
          (确定性)         (最大风险)          (确定性)
```

**关键认知**：合约本身通常是安全的，历史上的大额损失大多来自**验证器被攻破**或**消息验证逻辑漏洞**。

---

## 2. 架构设计

### 2.1 完整数据流

```
源链 (e.g. Ethereum)                    目标链 (e.g. BSC)
─────────────────────                   ──────────────────
用户调用 bridgeToken()
  │
  ├─ 扣除用户Token
  ├─ 锁定至合约
  ├─ 生成唯一 requestId
  └─ emit BridgeInitiated(requestId, ...)
                │
                │   Relayer监听事件
                │   收集验证器签名
                │
                ▼
                              验证签名 (多签)
                              检查 processedRequests[requestId]
                              调用 WrappedToken.mint()
                              emit TokenMinted(requestId, ...)
```

### 2.2 合约职责划分

```
BridgeSource.sol          BridgeDestination.sol      WrappedToken.sol
─────────────────         ─────────────────────      ────────────────
bridgeToken()    ←───→    mint()                     mint()   ← onlyBridge
unlock()                  burnAndBridge()             burn()
手续费管理                 多签验证                   ERC20标准
每日限额                   防重放                     桥权限控制
验证器管理
```

---

## 3. 必须熟记的代码模式

### 3.1 防重放三件套

这是跨链桥最核心的安全机制，**必须同时使用全部三层**：

```solidity
// 层1: RequestId 去重（最重要）
mapping(bytes32 => bool) public processedRequests;

function mint(..., bytes32 requestId) external {
    require(!processedRequests[requestId], "Already processed"); // ← 必须第一行检查
    processedRequests[requestId] = true;                         // ← 立即标记，防重入
    // ... 之后才执行业务逻辑
}

// 层2: 签名消息必须包含 chainId
bytes32 messageHash = keccak256(
    abi.encodePacked(
        requestId,
        recipient,
        token,
        amount,
        srcChainId,
        block.chainid   // ← 没有这个，签名可在任何链上重放！
    )
);

// 层3: 用户 Nonce（防止相同参数的请求被重排）
mapping(address => uint256) public userNonces;
uint256 nonce = userNonces[msg.sender]++;  // ← 先读后加，原子操作
```

### 3.2 ECDSA 多签验证

```solidity
/**
 * 核心要点：
 * 1. 签名必须按地址升序排列
 * 2. require(signer > lastSigner) 同时防止重复签名和无序签名
 * 3. 防止签名可塑性攻击 (s值检查)
 */
function _verifySignatures(
    bytes32 hash,
    bytes[] calldata signatures
) internal view returns (bool) {
    require(signatures.length >= requiredSignatures, "Not enough signatures");
    
    address lastSigner = address(0); // 初始值为0，确保第一个签名者地址 > 0
    
    for (uint256 i = 0; i < requiredSignatures; i++) {
        address signer = _recoverSigner(hash, signatures[i]);
        
        require(signer > lastSigner, "Must be sorted & unique"); // 一行解决重复+排序
        require(isValidator[signer], "Not a validator");
        
        lastSigner = signer;
    }
    return true;
}

function _recoverSigner(bytes32 hash, bytes calldata sig) 
    internal pure returns (address) 
{
    require(sig.length == 65, "Invalid length");
    bytes32 r; bytes32 s; uint8 v;
    
    assembly {
        r := calldataload(sig.offset)
        s := calldataload(add(sig.offset, 32))
        v := byte(0, calldataload(add(sig.offset, 64)))
    }
    
    // 防签名可塑性 (EIP-2): s 值必须在下半曲线
    require(
        uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
        "Invalid s"
    );
    require(v == 27 || v == 28, "Invalid v");
    
    address signer = ecrecover(hash, v, r, s);
    require(signer != address(0), "Zero address"); // ecrecover失败返回0
    
    return signer;
}
```

### 3.3 Checks-Effects-Interactions (CEI)

```solidity
// 正确顺序
function unlock(bytes32 requestId, address recipient, address token, uint256 amount, ...) 
    external nonReentrant 
{
    // 1. CHECKS: 所有验证
    require(!processedRequests[requestId], "Already processed");
    require(lockedBalance[token] >= amount, "Insufficient balance");
    // ... 签名验证 ...
    
    // 2. EFFECTS: 更新状态（在转账之前！）
    processedRequests[requestId] = true;
    lockedBalance[token] -= amount;
    
    // 3. INTERACTIONS: 外部调用放最后
    IERC20(token).safeTransfer(recipient, amount);
}

// 错误顺序（有重入风险）
function unlock_BAD(...) external {
    require(!processedRequests[requestId], "Already processed");
    IERC20(token).safeTransfer(recipient, amount); // ← 转账在前
    processedRequests[requestId] = true;            // ← 标记在后，重入窗口！
    lockedBalance[token] -= amount;
}
```

### 3.4 RequestId 生成规范

```solidity
// 好的 requestId：包含所有唯一性要素
bytes32 requestId = keccak256(
    abi.encodePacked(
        msg.sender,      // 发送者
        recipient,       // 接收者
        token,           // Token地址
        amount,          // 数量
        destChainId,     // 目标链
        nonce,           // 用户nonce（防碰撞）
        block.chainid,   // 源链ID
        block.timestamp  // 时间戳（额外熵）
    )
);
```

> **注意**：`block.timestamp` 可被矿工小幅操纵，但在requestId生成中用于增加熵是可接受的，因为nonce已经保证唯一性。

### 3.5 SafeERC20 使用

```solidity
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract Bridge {
    using SafeERC20 for IERC20;
    
    // 使用 SafeERC20 - 处理非标准ERC20（如USDT不返回bool）
    IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
    IERC20(token).safeTransfer(recipient, amount);
    
    // 不要用原生transfer - 某些Token会静默失败
    IERC20(token).transferFrom(msg.sender, address(this), amount);
}
```

### 3.6 每日限额防护

```solidity
mapping(address => mapping(uint256 => uint256)) public dailyVolume;
// token => (timestamp / 1 days) => accumulated volume

mapping(address => uint256) public dailyLimit;

function _checkDailyLimit(address token, uint256 amount) internal {
    uint256 today = block.timestamp / 1 days; // 按天分桶
    uint256 newVolume = dailyVolume[token][today] + amount;
    
    require(newVolume <= dailyLimit[token], "Daily limit exceeded");
    dailyVolume[token][today] = newVolume;
}
```

---

## 4. 安全攻击面与防护

### 4.1 攻击面全景图

```
┌─────────────────────────────────────────────────────────┐
│                    跨链桥攻击面                           │
├─────────────┬───────────────────────────────────────────┤
│ 链上攻击    │ 重放攻击、重入、整数溢出、权限绕过          │
│ 链下攻击    │ 验证器私钥泄露、Relayer伪造消息             │
│ 消息层攻击  │ 消息哈希碰撞、签名可塑性、跨链重放          │
│ 经济攻击    │ 流动性操纵、价格预言机攻击                  │
└─────────────┴───────────────────────────────────────────┘
```

### 4.2 攻击类型详解

#### 重放攻击 (Replay Attack)

**场景**：攻击者重复提交同一笔合法的跨链请求，多次获得 Token。

```
正常流程: 请求A → mint 100 Token 
攻击流程: 请求A → mint 100 Token 
          请求A（重放）→ mint 100 Token  ← 应被拒绝！
```

**防护**：
```solidity
mapping(bytes32 => bool) public processedRequests;
require(!processedRequests[requestId], "Already processed");
processedRequests[requestId] = true; // 立即标记
```

#### 跨链重放攻击 (Cross-Chain Replay)

**场景**：攻击者把链A上验证的签名拿到链B上重放。

```
链A: 验证器签名 mint(requestId, user, 100 USDC on chainId=1) 
链B: 攻击者用同样签名调用 mint() → 获得100 USDC on chainId=56 ← 危险！
```

**防护**：签名消息必须包含 `block.chainid`：
```solidity
bytes32 hash = keccak256(abi.encodePacked(
    requestId, recipient, token, amount, srcChainId,
    block.chainid  // ← 这一行是关键！
));
```

#### 签名可塑性攻击 (Signature Malleability)

**场景**：ECDSA签名存在两个合法形式 `(r, s, v)` 和 `(r, -s mod n, v^1)`，攻击者可以篡改签名绕过某些去重检查。

**防护**：
```solidity
// 限制 s 值在下半曲线（OpenZeppelin ECDSA库已处理）
require(
    uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
    "Invalid s value"
);
```

#### 重入攻击 (Reentrancy)

**防护组合**：
1. `nonReentrant` 修饰符（OpenZeppelin）
2. CEI 模式（先更新状态，再转账）
3. 两者同时使用，双重保险

#### 虚假存款攻击 (Fake Deposit)

**场景**：攻击者调用 `bridgeToken()` 时转入 fee-on-transfer Token，实际锁定的金额少于声明金额，但目标链 mint 了完整金额。

**防护**：
```solidity
function bridgeToken(address token, uint256 amount, ...) external {
    uint256 balanceBefore = IERC20(token).balanceOf(address(this));
    IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
    uint256 actualReceived = IERC20(token).balanceOf(address(this)) - balanceBefore;
    
    // 用实际收到的金额，而不是 amount
    lockedBalance[token] += actualReceived;
    emit BridgeInitiated(requestId, ..., actualReceived, ...); // ← 发出实际金额
}
```

### 4.3 权限控制矩阵

| 函数 | 调用者 | 风险 |
|------|--------|------|
| `bridgeToken()` | 任何用户 | 中（输入验证） |
| `unlock()` | 任何人（签名保护） | 高（资产转移） |
| `mint()` | 任何人（签名保护） | 高（资产铸造） |
| `burnAndBridge()` | Token持有者 | 中 |
| `addValidator()` | Owner | 极高（信任根） |
| `pause()` | Owner | 高（可DoS） |
| `emergencyWithdraw()` | Owner | 极高（中心化风险） |

---

## 5. Foundry 测试技巧

### 5.1 模拟多链环境

```solidity
// 切换链ID - 测试跨链重放防护的关键
vm.chainId(1);    // 模拟以太坊主网
vm.chainId(56);   // 模拟BSC

// 在测试中验证链ID
assertEq(block.chainid, 56);
```

### 5.2 生成排序的多签

```solidity
// 多签验证器地址必须有序，测试时需要排序
function _getSortedSignatures(bytes32 hash) internal view returns (bytes[] memory) {
    // 用私钥生成签名
    (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(pk1, hash);
    (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(pk2, hash);
    
    bytes memory sig1 = abi.encodePacked(r1, s1, v1);
    bytes memory sig2 = abi.encodePacked(r2, s2, v2);
    
    // 按地址排序
    address addr1 = vm.addr(pk1);
    address addr2 = vm.addr(pk2);
    
    bytes[] memory sigs = new bytes[](2);
    if (addr1 < addr2) {
        sigs[0] = sig1; sigs[1] = sig2;
    } else {
        sigs[0] = sig2; sigs[1] = sig1;
    }
    return sigs;
}
```

### 5.3 事件断言

```solidity
// 验证跨链事件是否正确发出
vm.expectEmit(true, true, false, true);
emit BridgeInitiated(
    expectedRequestId,
    user,
    recipient,
    address(token),
    expectedAmount,
    // ...
);
srcBridge.bridgeToken(address(token), amount, recipient, DST_CHAIN_ID);
```

### 5.4 常用测试模式

```solidity
// 测试重放必须revert
function test_Replay_Reverts() public {
    // 第一次执行（成功）
    bridge.mint(requestId, ...);
    
    // 第二次执行（必须失败）
    vm.expectRevert("Already processed");
    bridge.mint(requestId, ...); // 同样的requestId
}

// 测试签名验证
function test_InvalidSig_Reverts() public {
    uint256 fakePk = 0xDEAD;
    (uint8 v, bytes32 r, bytes32 s) = vm.sign(fakePk, hash);
    bytes[] memory sigs = new bytes[](1);
    sigs[0] = abi.encodePacked(r, s, v);
    
    vm.expectRevert("Not a validator");
    bridge.mint(requestId, ..., sigs);
}

// 测试暂停
function test_PausedBridge_Reverts() public {
    vm.prank(owner);
    bridge.pause();
    
    vm.prank(user);
    vm.expectRevert(Pausable.EnforcedPause.selector);
    bridge.bridgeToken(...);
}
```

### 5.5 不变量测试 (Invariant Testing)

```solidity
/**
 * 核心不变量：锁定余额 ≥ 已mint的wrapped token总量
 * 如果这个不变量被打破，说明桥已经被攻击
 */
contract BridgeInvariantTest is Test {
    function invariant_lockedBalanceGeTotalMinted() public view {
        uint256 locked = srcBridge.lockedBalance(address(token));
        uint256 totalMinted = wrappedToken.totalSupply();
        
        assertGe(locked, totalMinted, "INVARIANT BROKEN: Bridge is insolvent!");
    }
}
```

---

## 6. 真实漏洞案例

### 6.1 Ronin Bridge ($625M, 2022.03)

**漏洞类型**：验证器私钥泄露（链下攻击）

**背景**：Ronin使用9个验证器，需要5/9多签。攻击者通过社会工程学攻击获得了Sky Mavis控制的4个验证器私钥，再加上Axie DAO之前授权给Sky Mavis的1个验证器签名权，凑够5个。

**教训**：
- 验证器的密钥管理和运营安全与合约安全同等重要
- 不应将多个验证器的密钥托管在同一方
- 多签阈值应尽量高（如7/10而非5/9）

### 6.2 Wormhole ($320M, 2022.02)

**漏洞类型**：签名验证逻辑漏洞

**根因**：合约调用了已弃用的 `secp256k1_recover_pubkey` 系统调用，该调用**不验证签名是否有效**，直接返回成功。攻击者无需任何有效签名即可伪造跨链消息。

**教训**：
- 密码学原语的升级必须审查所有调用路径
- 不要信任第三方系统调用的默认行为
- 升级合约时重点审查安全相关函数

### 6.3 Nomad Bridge ($190M, 2022.08)

**漏洞类型**：消息验证逻辑错误（可被任意人触发）

**根因**：合约升级时将 `committedRoot` 初始化为 `0x0`，而消息验证逻辑中 `acceptableRoot(0x0) == true`，导致任何以 `0x0` 作为根的消息都能通过验证。攻击者只需复制原始交易并修改接收地址即可。

**教训**：
- 初始化值的安全影响必须全面审查
- 升级合约时不能假设链上状态与新代码的兼容性
- "任意人可触发"的漏洞往往导致全额损失（因为会被大量抢先机器人利用）

### 6.4 Multichain ($126M, 2023.07)

**漏洞类型**：运营安全问题（中心化风险）

**背景**：CEO被中国警方拘留，MPC私钥由其一人掌握，导致无法正常操作合约，最终发生资金损失。

**教训**：
- 关键操作密钥不能由单人掌握
- 即使合约代码安全，运营层面的中心化也是巨大风险

---

## 7. 审计 Checklist

### 7.1 核心安全检查

```
消息验证
□ 签名消息是否包含 chainId（防跨链重放）
□ 签名消息是否包含合约地址（防跨合约重放）
□ 是否使用 EIP-191 前缀（\x19Ethereum Signed Message\n32）
□ 是否有防签名可塑性检查（s值限制）
□ 多签是否要求签名者地址排序（防重复）
□ 验证器地址是否经过严格白名单控制

防重放
□ 每个 requestId 是否只能被处理一次
□ processedRequests 是否在业务逻辑前标记
□ nonce 是否正确递增且不可复用

资产安全
□ 是否使用 SafeERC20
□ 是否处理 fee-on-transfer Token（实收金额检查）
□ unlock/mint 前是否检查余额
□ 是否有每日限额防护

权限控制
□ 所有管理函数是否有 onlyOwner 限制
□ WrappedToken 的 mint 是否只有 bridge 合约可调用
□ 紧急提款是否只在 paused 状态可用
□ 验证器增删是否有时间锁

重入
□ 所有外部调用函数是否使用 nonReentrant
□ 状态更新是否在外部调用之前（CEI模式）

其他
□ 是否支持 Token 黑白名单
□ 链ID是否在白名单中
□ 是否有暂停机制
□ 是否有最小/最大金额限制
```

### 7.2 Foundry 验证命令

```bash
# 运行所有测试
forge test -vvv

# 只运行特定合约的测试
forge test --match-contract BridgeTest -vvv

# 运行特定测试函数
forge test --match-test test_ReplayAttack -vvv

# 运行不变量测试
forge test --match-contract BridgeInvariantTest --invariant-runs 1000

# 查看 gas 消耗
forge test --gas-report

# 代码覆盖率
forge coverage
```

---

## 8. 参考资源

### 工具

| 工具 | 用途 | 链接 |
|------|------|------|
| Foundry | 测试框架 | https://book.getfoundry.sh |
| OpenZeppelin | 安全库 | https://docs.openzeppelin.com |
| Slither | 静态分析 | https://github.com/crytic/slither |
| Phalcon | 交易分析 | https://phalcon.xyz |
| DeFiHackLabs | PoC参考 | https://github.com/SunWeb3Sec/DeFiHackLabs |

### 延伸阅读

- [EIP-191: Signed Data Standard](https://eips.ethereum.org/EIPS/eip-191)
- [EIP-712: Typed Structured Data Hashing](https://eips.ethereum.org/EIPS/eip-712)（更完善的签名方案）
- [Rekt.news 漏洞数据库](https://rekt.news)
- [Blockchain Bridge Security: A Comprehensive Analysis](https://github.com/ConsenSys/smart-contract-best-practices)

### 进阶：EIP-712 签名（生产推荐）

相比本文的 `abi.encodePacked` 方案，生产环境更推荐 EIP-712，它提供更强的类型安全和更好的钱包支持：

```solidity
bytes32 public DOMAIN_SEPARATOR;
bytes32 public constant BRIDGE_TYPEHASH = keccak256(
    "BridgeRequest(bytes32 requestId,address recipient,address token,uint256 amount,uint256 srcChainId,uint256 dstChainId)"
);

constructor() {
    DOMAIN_SEPARATOR = keccak256(abi.encode(
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        keccak256("CrossChainBridge"),
        keccak256("1"),
        block.chainid,
        address(this)
    ));
}

function _hashBridgeRequest(BridgeRequest memory req) internal view returns (bytes32) {
    return keccak256(abi.encodePacked(
        "\x19\x01",
        DOMAIN_SEPARATOR,
        keccak256(abi.encode(BRIDGE_TYPEHASH, req.requestId, req.recipient, ...))
    ));
}
```

---

*文档版本：v1.0 · 基于 Solidity 0.8.20 + Foundry*  
*配套代码：`BridgeSource.sol` / `BridgeDestination.sol` / `BridgeTest.t.sol`*
