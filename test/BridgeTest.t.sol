// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "forge-std/console.sol";
import "../src/bridge/BridgeSource.sol";
import "../src/bridge/BridgeDestination.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title BridgeTest
 * @notice 跨链桥完整测试套件
 * @dev 测试覆盖: 正常流程、重放攻击、签名伪造、权限控制
 */

// Mock ERC20
contract MockToken is ERC20 {
    constructor() ERC20("MockToken", "MTK") {
        _mint(msg.sender, 1_000_000 ether);
    }
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract BridgeTest is Test {

    BridgeSource public srcBridge;
    BridgeDestination public dstBridge;
    WrappedToken public wrappedToken;
    MockToken public token;

    // 测试账户
    address public owner = makeAddr("owner");
    address public user = makeAddr("user");
    address public recipient = makeAddr("recipient");
    address public feeRecipient = makeAddr("feeRecipient");

    // 验证器私钥 (用于签名)
    uint256 public validator1Pk = 0xA11CE;
    uint256 public validator2Pk = 0xB0B;
    uint256 public validator3Pk = 0xCAFE;
    address public validator1;
    address public validator2;
    address public validator3;

    // 链ID配置
    uint256 public SRC_CHAIN_ID = 1;    // 模拟以太坊主网
    uint256 public DST_CHAIN_ID = 56;   // 模拟BSC

    uint256 public BRIDGE_AMOUNT = 100 ether;

    // =========================================
    // Setup
    // =========================================

    function setUp() public {
        validator1 = vm.addr(validator1Pk);
        validator2 = vm.addr(validator2Pk);
        validator3 = vm.addr(validator3Pk);

        vm.startPrank(owner);

        // 部署源链Token和Bridge
        token = new MockToken();
        srcBridge = new BridgeSource();

        // 配置源链Bridge
        srcBridge.addSupportedChain(DST_CHAIN_ID);
        srcBridge.addSupportedToken(
            address(token),
            10_000 ether, // daily limit (adjusted for daily limit test)
            1 ether,         // min amount
            10_000 ether     // max amount
        );
        srcBridge.setFee(10, feeRecipient); // 0.1%

        // 配置验证器 (3/3 多签)
        srcBridge.addValidator(validator1);
        srcBridge.addValidator(validator2);
        srcBridge.addValidator(validator3);
        srcBridge.setRequiredSignatures(3);

        // 部署目标链Bridge和Wrapped Token
        dstBridge = new BridgeDestination();
        wrappedToken = new WrappedToken("Wrapped MTK", "wMTK", address(dstBridge));

        // 配置目标链
        dstBridge.addSupportedSrcChain(SRC_CHAIN_ID);
        dstBridge.registerWrappedToken(SRC_CHAIN_ID, address(token), address(wrappedToken));
        dstBridge.addValidator(validator1);
        dstBridge.addValidator(validator2);
        dstBridge.addValidator(validator3);
        dstBridge.setRequiredSignatures(3);

        // 设置Token映射
        srcBridge.setTokenMapping(address(token), DST_CHAIN_ID, address(wrappedToken));

        vm.stopPrank();

        // 给用户Token
        token.mint(user, 1000 ether);
        vm.prank(user);
        token.approve(address(srcBridge), type(uint256).max);
    }

    // =========================================
    // Test 1: 正常桥接流程
    // =========================================

    function test_BridgeToken_Success() public {
        console.log("=== Test: Normal Bridge Flow ===");

        uint256 userBalanceBefore = token.balanceOf(user);

        vm.prank(user);
        bytes32 requestId = srcBridge.bridgeToken(
            address(token),
            BRIDGE_AMOUNT,
            recipient,
            DST_CHAIN_ID
        );

        // 验证Token已锁定
        uint256 fee = (BRIDGE_AMOUNT * 10) / 10000;
        uint256 bridgedAmount = BRIDGE_AMOUNT - fee;

        assertEq(token.balanceOf(user), userBalanceBefore - BRIDGE_AMOUNT);
        assertEq(srcBridge.lockedBalance(address(token)), bridgedAmount);
        assertEq(token.balanceOf(feeRecipient), fee);

        console.log("RequestId:", uint256(requestId));
        console.log("Locked amount:", bridgedAmount);
        console.log("Fee collected:", fee);

        assertTrue(requestId != bytes32(0), "RequestId should not be zero");
    }

    // =========================================
    // Test 2: 目标链Mint流程
    // =========================================

    function test_MintOnDestination() public {
        console.log("=== Test: Mint on Destination Chain ===");

        // 模拟我们在目标链上 (chainId = DST_CHAIN_ID)
        vm.chainId(DST_CHAIN_ID);

        bytes32 requestId = keccak256("test-request-1");
        uint256 mintAmount = 99.9 ether; // 扣除手续费后的数量

        // 构建签名消息 (与合约逻辑一致)
        bytes32 messageHash = keccak256(
            abi.encodePacked(
                requestId,
                recipient,
                address(token),  // srcToken
                mintAmount,
                SRC_CHAIN_ID,
                DST_CHAIN_ID     // 当前链ID
            )
        );
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash)
        );

        // 生成多签 (必须排序: validator地址从小到大)
        bytes[] memory sigs = _getOrderedSignatures(ethHash);

        dstBridge.mint(
            requestId,
            recipient,
            address(token),
            mintAmount,
            SRC_CHAIN_ID,
            sigs
        );

        assertEq(wrappedToken.balanceOf(recipient), mintAmount);
        console.log("Wrapped tokens minted:", wrappedToken.balanceOf(recipient));
    }

    // =========================================
    // Test 3: 重放攻击防护
    // =========================================

    function test_ReplayAttack_Reverts() public {
        console.log("=== Test: Replay Attack Protection ===");

        vm.chainId(DST_CHAIN_ID);

        bytes32 requestId = keccak256("test-replay");
        uint256 amount = 50 ether;

        bytes32 messageHash = keccak256(
            abi.encodePacked(requestId, recipient, address(token), amount, SRC_CHAIN_ID, DST_CHAIN_ID)
        );
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash));
        bytes[] memory sigs = _getOrderedSignatures(ethHash);

        // 第一次: 成功
        dstBridge.mint(requestId, recipient, address(token), amount, SRC_CHAIN_ID, sigs);
        console.log("First mint: SUCCESS");

        // 第二次: 重放攻击，必须revert
        vm.expectRevert("Already processed");
        dstBridge.mint(requestId, recipient, address(token), amount, SRC_CHAIN_ID, sigs);
        console.log("Replay attack: REVERTED (as expected)");
    }

    // =========================================
    // Test 4: 跨链重放攻击 (用源链签名在目标链重放)
    // =========================================

    function test_CrossChainReplay_Reverts() public {
        console.log("=== Test: Cross-Chain Replay Protection ===");

        bytes32 requestId = keccak256("cross-chain-test");
        uint256 amount = 50 ether;

        // 攻击者用错误的chainId构建签名 (模拟源链签名)
        bytes32 wrongMessageHash = keccak256(
            abi.encodePacked(
                requestId,
                recipient,
                address(token),
                amount,
                SRC_CHAIN_ID,
                SRC_CHAIN_ID  // 错误: 用源链ID而非目标链ID
            )
        );
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", wrongMessageHash));
        bytes[] memory sigs = _getOrderedSignatures(ethHash);

        // 目标链上验证: 签名不匹配 (目标链会用DST_CHAIN_ID构建hash)
        vm.chainId(DST_CHAIN_ID);
        vm.expectRevert("Invalid signatures");
        dstBridge.mint(requestId, recipient, address(token), amount, SRC_CHAIN_ID, sigs);
        console.log("Cross-chain replay: REVERTED (as expected)");
    }

    // =========================================
    // Test 5: 非验证器签名
    // =========================================

    function test_FakeSignature_Reverts() public {
        console.log("=== Test: Fake Validator Signature ===");

        vm.chainId(DST_CHAIN_ID);

        bytes32 requestId = keccak256("fake-sig-test");
        uint256 amount = 50 ether;

        bytes32 messageHash = keccak256(
            abi.encodePacked(requestId, recipient, address(token), amount, SRC_CHAIN_ID, DST_CHAIN_ID)
        );
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash));

        // 使用非验证器私钥签名
        uint256 fakePk = 0xDEAD;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(fakePk, ethHash);
        bytes memory fakeSig = abi.encodePacked(r, s, v);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = fakeSig;

        vm.expectRevert("Not enough signatures");
        dstBridge.mint(requestId, recipient, address(token), amount, SRC_CHAIN_ID, sigs);
        console.log("Fake signature: REVERTED (as expected)");
    }

    // =========================================
    // Test 6: 每日限额
    // =========================================

    function test_DailyLimit_Exceeded() public {
        console.log("=== Test: Daily Volume Limit ===");

        // 铸造足够的Token给用户
        token.mint(user, 1_000_000 ether);
        vm.prank(user);
        token.approve(address(srcBridge), type(uint256).max);

        // 先做一笔大额交易 (接近限额)
        vm.prank(user);
        srcBridge.bridgeToken(address(token), 9_999 ether, recipient, DST_CHAIN_ID);

        // 再做一笔超过限额的交易
        vm.prank(user);
        vm.expectRevert("Daily limit exceeded");
        srcBridge.bridgeToken(address(token), 5000 ether, recipient, DST_CHAIN_ID);
        console.log("Daily limit exceeded: REVERTED (as expected)");
    }

    // =========================================
    // Test 7: Nonce递增
    // =========================================

    function test_NonceIncrement() public {
        console.log("=== Test: Nonce Increment ===");

        assertEq(srcBridge.userNonces(user), 0);

        vm.prank(user);
        srcBridge.bridgeToken(address(token), 10 ether, recipient, DST_CHAIN_ID);
        assertEq(srcBridge.userNonces(user), 1);

        vm.prank(user);
        srcBridge.bridgeToken(address(token), 10 ether, recipient, DST_CHAIN_ID);
        assertEq(srcBridge.userNonces(user), 2);

        console.log("After 2 bridges, nonce =", srcBridge.userNonces(user));
    }

    // =========================================
    // Test 8: 暂停机制
    // =========================================

    function test_Pause_BlocksBridging() public {
        console.log("=== Test: Pause Mechanism ===");

        vm.prank(owner);
        srcBridge.pause();

        vm.prank(user);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        srcBridge.bridgeToken(address(token), 10 ether, recipient, DST_CHAIN_ID);
        console.log("Bridge paused: REVERTED (as expected)");

        // 恢复
        vm.prank(owner);
        srcBridge.unpause();

        vm.prank(user);
        srcBridge.bridgeToken(address(token), 10 ether, recipient, DST_CHAIN_ID);
        console.log("Bridge unpaused: SUCCESS");
    }

    // =========================================
    // 辅助函数: 生成排序后的多签
    // =========================================

    /**
     * @notice 生成3个验证器的排序签名
     * @dev 多签必须按地址从小到大排序，防止重复
     */
    function _getOrderedSignatures(bytes32 hash) internal view returns (bytes[] memory) {
        // 获取三个签名
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(validator1Pk, hash);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(validator2Pk, hash);
        (uint8 v3, bytes32 r3, bytes32 s3) = vm.sign(validator3Pk, hash);

        bytes memory sig1 = abi.encodePacked(r1, s1, v1);
        bytes memory sig2 = abi.encodePacked(r2, s2, v2);
        bytes memory sig3 = abi.encodePacked(r3, s3, v3);

        // 按签名者地址排序
        address[] memory addrs = new address[](3);
        addrs[0] = validator1;
        addrs[1] = validator2;
        addrs[2] = validator3;

        bytes[] memory rawSigs = new bytes[](3);
        rawSigs[0] = sig1;
        rawSigs[1] = sig2;
        rawSigs[2] = sig3;

        // 简单冒泡排序
        for (uint i = 0; i < 3; i++) {
            for (uint j = 0; j < 2 - i; j++) {
                if (addrs[j] > addrs[j + 1]) {
                    (addrs[j], addrs[j + 1]) = (addrs[j + 1], addrs[j]);
                    (rawSigs[j], rawSigs[j + 1]) = (rawSigs[j + 1], rawSigs[j]);
                }
            }
        }

        return rawSigs;
    }
}
