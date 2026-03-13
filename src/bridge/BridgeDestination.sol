// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title WrappedToken
 * @notice 目标链上的wrapped token，支持bridge合约mint/burn
 */
contract WrappedToken is ERC20, ERC20Burnable, Ownable {
    address public bridge;

    modifier onlyBridge() {
        require(msg.sender == bridge, "Only bridge");
        _;
    }

    constructor(
        string memory name,
        string memory symbol,
        address _bridge
    ) ERC20(name, symbol) Ownable(msg.sender) {
        bridge = _bridge;
    }

    function mint(address to, uint256 amount) external onlyBridge {
        _mint(to, amount);
    }

    // burn由用户直接调用 (ERC20Burnable继承)
    // 或由bridge合约调用burnFrom

    function setBridge(address _bridge) external onlyOwner {
        bridge = _bridge;
    }
}

/**
 * @title BridgeDestination
 * @notice 跨链桥目标链合约 - 负责铸造wrapped token
 * @dev Relayer提交源链事件证明 → 验证签名 → Mint
 *
 * 核心攻击面:
 * 1. 重放攻击: processedRequests mapping防护
 * 2. 签名验证: 多验证器多签
 * 3. 链ID混淆: 消息中必须包含destChainId
 */
contract BridgeDestination is ReentrancyGuard, Ownable, Pausable {

    constructor() Ownable(msg.sender) {}

    // =========================================
    // 状态变量
    // =========================================

    // 目标链Token映射 (srcChainId => srcToken => wrappedToken)
    mapping(uint256 => mapping(address => address)) public wrappedTokens;

    // 防重放: 已处理的请求
    mapping(bytes32 => bool) public processedRequests;

    // 多签验证器
    mapping(address => bool) public isValidator;
    uint256 public validatorCount;
    uint256 public requiredSignatures;

    // 支持的源链
    mapping(uint256 => bool) public supportedSrcChains;

    // =========================================
    // 事件
    // =========================================

    event TokenMinted(
        bytes32 indexed requestId,
        address indexed recipient,
        address wrappedToken,
        uint256 amount,
        uint256 srcChainId
    );

    event BurnInitiated(
        bytes32 indexed burnId,
        address indexed sender,
        address wrappedToken,
        uint256 amount,
        uint256 destChainId,  // 目标链 = 源链
        address destToken,
        address recipient
    );

    // =========================================
    // 核心函数1: Relayer提交证明，铸造Token
    // =========================================

    /**
     * @notice Relayer提交源链BridgeInitiated事件的多签证明
     * @param requestId 源链上的requestId
     * @param recipient 接收者
     * @param srcToken 源链Token地址
     * @param amount 铸造数量
     * @param srcChainId 源链ID
     * @param signatures 验证器签名
     */
    function mint(
        bytes32 requestId,
        address recipient,
        address srcToken,
        uint256 amount,
        uint256 srcChainId,
        bytes[] calldata signatures
    ) external nonReentrant whenNotPaused {
        // --- 基础验证 ---
        require(supportedSrcChains[srcChainId], "Unsupported source chain");
        require(recipient != address(0), "Invalid recipient");
        require(amount > 0, "Zero amount");

        // --- 防重放 ---
        require(!processedRequests[requestId], "Already processed");
        processedRequests[requestId] = true;

        // --- 构建并验证签名 ---
        // 注意: 必须包含 block.chainid (目标链ID) 防止跨链重放
        bytes32 messageHash = keccak256(
            abi.encodePacked(
                requestId,
                recipient,
                srcToken,
                amount,
                srcChainId,
                block.chainid  // 目标链chainId，防止在另一条链上重放
            )
        );

        require(
            _verifySignatures(toEthSignedMessageHash(messageHash), signatures),
            "Invalid signatures"
        );

        // --- 获取wrapped token ---
        address wrappedToken = wrappedTokens[srcChainId][srcToken];
        require(wrappedToken != address(0), "No wrapped token");

        // --- 铸造 ---
        WrappedToken(wrappedToken).mint(recipient, amount);

        emit TokenMinted(requestId, recipient, wrappedToken, amount, srcChainId);
    }

    // =========================================
    // 核心函数2: 用户Burn，返回源链
    // =========================================

    /**
     * @notice 用户销毁wrapped token，发起返回跨链
     * @dev Burn + Emit Event → Relayer监听 → 源链Unlock
     */
    function burnAndBridge(
        address wrappedToken,
        uint256 amount,
        address recipient,
        uint256 destChainId  // 要返回的源链ID
    ) external nonReentrant whenNotPaused {
        require(amount > 0, "Zero amount");
        require(recipient != address(0), "Invalid recipient");

        // --- 验证是否为合法wrapped token ---
        // 需要反向查找 (简化版: 直接检查address)
        require(_isValidWrappedToken(wrappedToken), "Not a valid wrapped token");

        // --- 生成唯一burnId ---
        bytes32 burnId = keccak256(
            abi.encodePacked(
                msg.sender,
                wrappedToken,
                amount,
                destChainId,
                block.timestamp,
                block.chainid
            )
        );

        // --- 获取源链Token地址 ---
        address destToken = _getDestToken(wrappedToken, destChainId);

        // --- Burn Token ---
        // Checks-Effects-Interactions: 先burn再emit
        WrappedToken(wrappedToken).burnFrom(msg.sender, amount);

        emit BurnInitiated(
            burnId,
            msg.sender,
            wrappedToken,
            amount,
            destChainId,
            destToken,
            recipient
        );
    }

    // =========================================
    // 签名验证 (与源链相同模式)
    // =========================================

    function _verifySignatures(
        bytes32 hash,
        bytes[] calldata signatures
    ) internal view returns (bool) {
        require(signatures.length >= requiredSignatures, "Not enough signatures");

        address lastSigner = address(0);

        for (uint256 i = 0; i < requiredSignatures; i++) {
            address signer = _recoverSigner(hash, signatures[i]);
            // 如果签名顺序或签名者无效，则返回 false（由调用方 revert 为 `Invalid signatures`）
            if (signer <= lastSigner) {
                return false;
            }
            if (!isValidator[signer]) {
                return false;
            }

            lastSigner = signer;
        }

        return true;
    }

    function _recoverSigner(
        bytes32 hash,
        bytes calldata sig
    ) internal pure returns (address) {
        require(sig.length == 65, "Bad sig length");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "Bad s");
        require(v == 27 || v == 28, "Bad v");
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "Zero signer");
        return signer;
    }

    function toEthSignedMessageHash(bytes32 hash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash));
    }

    // =========================================
    // 辅助函数
    // =========================================

    mapping(address => bool) internal _validWrappedTokens;
    mapping(address => mapping(uint256 => address)) internal _wrappedToSrc; // wrappedToken => destChainId => srcToken

    function _isValidWrappedToken(address token) internal view returns (bool) {
        return _validWrappedTokens[token];
    }

    function _getDestToken(address wrappedToken, uint256 destChainId) internal view returns (address) {
        return _wrappedToSrc[wrappedToken][destChainId];
    }

    // =========================================
    // 管理函数
    // =========================================

    function registerWrappedToken(
        uint256 srcChainId,
        address srcToken,
        address _wrappedToken
    ) external onlyOwner {
        wrappedTokens[srcChainId][srcToken] = _wrappedToken;
        _validWrappedTokens[_wrappedToken] = true;
        _wrappedToSrc[_wrappedToken][srcChainId] = srcToken;
    }

    function addSupportedSrcChain(uint256 chainId) external onlyOwner {
        supportedSrcChains[chainId] = true;
    }

    function addValidator(address v) external onlyOwner {
        require(!isValidator[v], "Already validator");
        isValidator[v] = true;
        validatorCount++;
    }

    function setRequiredSignatures(uint256 _req) external onlyOwner {
        require(_req <= validatorCount, "Exceeds count");
        requiredSignatures = _req;
    }

    function pause() external onlyOwner { _pause(); }
    function unpause() external onlyOwner { _unpause(); }
}
