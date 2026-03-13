// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title BridgeSource
 * @notice 跨链桥源链合约 - 负责锁定资产并发出跨链消息
 * @dev 核心模式: Lock & Emit Event → Relayer → Mint on Destination
 *
 * 攻击面核心:
 * 1. 重放攻击 (nonce + chainId)
 * 2. 签名伪造 (ECDSA验证)
 * 3. 重入攻击 (ReentrancyGuard)
 * 4. 整数溢出 (Solidity 0.8+自动检查)
 * 5. 流动性操纵 (每日限额)
 */
contract BridgeSource is ReentrancyGuard, Ownable, Pausable {
    using SafeERC20 for IERC20;

    constructor() Ownable(msg.sender) {}

    // =========================================
    // 数据结构 - 必须熟记
    // =========================================

    struct BridgeRequest {
        address sender;        // 源链发送者
        address recipient;     // 目标链接收者
        address token;         // 源链Token地址
        uint256 amount;        // 锁定数量
        uint256 destChainId;   // 目标链ID
        uint256 nonce;         // 防重放
        uint256 timestamp;
    }

    // =========================================
    // 状态变量
    // =========================================

    // 支持的目标链
    mapping(uint256 => bool) public supportedChains;

    // 支持的Token白名单
    mapping(address => bool) public supportedTokens;

    // 目标链对应的Token映射 (srcToken => destChainId => destToken)
    mapping(address => mapping(uint256 => address)) public tokenMapping;

    // 防重放: 记录已处理的nonce
    // user => nonce => used
    mapping(address => mapping(uint256 => bool)) public usedNonces;

    // 每个用户的当前nonce (递增)
    mapping(address => uint256) public userNonces;

    // 每日限额防护
    mapping(address => mapping(uint256 => uint256)) public dailyVolume; // token => day => volume
    mapping(address => uint256) public dailyLimit; // token => limit

    // 锁定的资产总量
    mapping(address => uint256) public lockedBalance;

    // 手续费 (basis points, 1 = 0.01%)
    uint256 public feeBps = 10; // 0.1%
    address public feeRecipient;

    // 最小/最大桥接金额
    mapping(address => uint256) public minBridgeAmount;
    mapping(address => uint256) public maxBridgeAmount;

    // =========================================
    // 事件 - Relayer监听这些事件
    // =========================================

    event BridgeInitiated(
        bytes32 indexed requestId,  // keccak256哈希，唯一标识
        address indexed sender,
        address indexed recipient,
        address token,
        uint256 amount,
        uint256 fee,
        uint256 destChainId,
        address destToken,
        uint256 nonce,
        uint256 srcChainId
    );

    event BridgeCancelled(bytes32 indexed requestId, address indexed sender);
    event TokenAdded(address indexed token, uint256 dailyLimit);
    event ChainAdded(uint256 indexed chainId);

    // =========================================
    // 核心函数1: 发起跨链
    // =========================================

    /**
     * @notice 用户锁定Token，发起跨链请求
     * @dev 这是最重要的函数，安全检查必须全面
     */
    function bridgeToken(
        address token,
        uint256 amount,
        address recipient,
        uint256 destChainId
    ) external nonReentrant whenNotPaused returns (bytes32 requestId) {
        // --- 基础验证 ---
        require(supportedTokens[token], "Token not supported");
        require(supportedChains[destChainId], "Chain not supported");
        require(recipient != address(0), "Invalid recipient");
        require(destChainId != block.chainid, "Same chain");

        // --- 金额验证 ---
        require(amount >= minBridgeAmount[token], "Amount too small");
        require(amount <= maxBridgeAmount[token], "Amount too large");

        // --- 每日限额检查 ---
        uint256 today = block.timestamp / 1 days;
        require(
            dailyVolume[token][today] + amount <= dailyLimit[token],
            "Daily limit exceeded"
        );
        dailyVolume[token][today] += amount;

        // --- 手续费计算 ---
        uint256 fee = (amount * feeBps) / 10000;
        uint256 bridgeAmount = amount - fee;

        // --- 获取nonce (防重放) ---
        uint256 nonce = userNonces[msg.sender]++;

        // --- 锁定Token ---
        // 注意: 先更新状态，再转账 (Checks-Effects-Interactions)
        lockedBalance[token] += bridgeAmount;

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);

        // 收取手续费
        if (fee > 0) {
            IERC20(token).safeTransfer(feeRecipient, fee);
        }

        // --- 生成唯一请求ID ---
        requestId = keccak256(
            abi.encodePacked(
                msg.sender,
                recipient,
                token,
                bridgeAmount,
                destChainId,
                nonce,
                block.chainid,
                block.timestamp
            )
        );

        // --- 获取目标链Token地址 ---
        address destToken = tokenMapping[token][destChainId];
        require(destToken != address(0), "No token mapping");

        // --- 发出事件 (Relayer监听) ---
        emit BridgeInitiated(
            requestId,
            msg.sender,
            recipient,
            token,
            bridgeAmount,
            fee,
            destChainId,
            destToken,
            nonce,
            block.chainid
        );
    }

    // =========================================
    // 核心函数2: 处理从目标链返回的消息 (解锁)
    // =========================================

    /**
     * @notice Relayer提交目标链的burn证明，解锁源链资产
     * @dev 这里的签名验证是安全核心
     * @param requestId 原始请求ID
     * @param recipient 解锁接收地址
     * @param token Token地址
     * @param amount 解锁数量
     * @param signatures 多签验证器签名集合
     */
    function unlock(
        bytes32 requestId,
        address recipient,
        address token,
        uint256 amount,
        bytes[] calldata signatures
    ) external nonReentrant whenNotPaused {
        // --- 防重放: 检查requestId是否已处理 ---
        require(!processedRequests[requestId], "Already processed");
        processedRequests[requestId] = true;

        // --- 构建签名消息 ---
        bytes32 messageHash = keccak256(
            abi.encodePacked(
                requestId,
                recipient,
                token,
                amount,
                block.chainid  // 必须包含chainId防跨链重放
            )
        );
        bytes32 ethSignedHash = toEthSignedMessageHash(messageHash);

        // --- 多签验证 ---
        require(
            _verifySignatures(ethSignedHash, signatures),
            "Invalid signatures"
        );

        // --- 检查锁定余额 ---
        require(lockedBalance[token] >= amount, "Insufficient locked balance");
        lockedBalance[token] -= amount;

        // --- 解锁Token给用户 ---
        IERC20(token).safeTransfer(recipient, amount);

        emit BridgeUnlocked(requestId, recipient, token, amount);
    }

    // =========================================
    // 签名验证 - 安全核心
    // =========================================

    mapping(address => bool) public isValidator;
    uint256 public validatorCount;
    uint256 public requiredSignatures; // 例: 3/5 多签
    mapping(bytes32 => bool) public processedRequests;

    /**
     * @notice 验证多签 - 必须熟记这个模式
     * @dev 防止: 签名重复使用、签名顺序操纵
     */
    function _verifySignatures(
        bytes32 hash,
        bytes[] calldata signatures
    ) internal view returns (bool) {
        require(signatures.length >= requiredSignatures, "Not enough signatures");

        address lastSigner = address(0);

        for (uint256 i = 0; i < requiredSignatures; i++) {
            address signer = recoverSigner(hash, signatures[i]);

            // 关键: 签名必须严格递增排序，防止重复签名
            require(signer > lastSigner, "Signatures must be sorted");
            require(isValidator[signer], "Not a validator");

            lastSigner = signer;
        }

        return true;
    }

    /**
     * @notice ECDSA签名恢复 - 必须熟记
     */
    function recoverSigner(
        bytes32 hash,
        bytes calldata signature
    ) public pure returns (address) {
        require(signature.length == 65, "Invalid signature length");

        bytes32 r;
        bytes32 s;
        uint8 v;

        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }

        // 防止签名可塑性攻击 (EIP-2)
        require(
            uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
            "Invalid s value"
        );

        require(v == 27 || v == 28, "Invalid v value");

        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "Invalid signature");

        return signer;
    }

    function toEthSignedMessageHash(bytes32 hash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
    }

    // =========================================
    // 管理函数
    // =========================================

    function addSupportedToken(
        address token,
        uint256 _dailyLimit,
        uint256 _minAmount,
        uint256 _maxAmount
    ) external onlyOwner {
        supportedTokens[token] = true;
        dailyLimit[token] = _dailyLimit;
        minBridgeAmount[token] = _minAmount;
        maxBridgeAmount[token] = _maxAmount;
        emit TokenAdded(token, _dailyLimit);
    }

    function addSupportedChain(uint256 chainId) external onlyOwner {
        supportedChains[chainId] = true;
        emit ChainAdded(chainId);
    }

    function setTokenMapping(
        address srcToken,
        uint256 destChainId,
        address destToken
    ) external onlyOwner {
        tokenMapping[srcToken][destChainId] = destToken;
    }

    function addValidator(address validator) external onlyOwner {
        require(!isValidator[validator], "Already validator");
        isValidator[validator] = true;
        validatorCount++;
    }

    function setRequiredSignatures(uint256 _required) external onlyOwner {
        require(_required <= validatorCount, "Exceeds validator count");
        requiredSignatures = _required;
    }

    function setFee(uint256 _feeBps, address _feeRecipient) external onlyOwner {
        require(_feeBps <= 100, "Fee too high"); // max 1%
        feeBps = _feeBps;
        feeRecipient = _feeRecipient;
    }

    function pause() external onlyOwner { _pause(); }
    function unpause() external onlyOwner { _unpause(); }

    // 紧急提款 (仅暂停状态)
    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwner {
        require(paused(), "Not paused");
        IERC20(token).safeTransfer(to, amount);
    }

    event BridgeUnlocked(bytes32 indexed requestId, address indexed recipient, address token, uint256 amount);
}
