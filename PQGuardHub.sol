// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQSig, IPQGuardHub} from "./IPQGuardHub.sol";

interface IERC20Min {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract PQGuardHub is IPQGuardHub {
    bytes32 public constant ACTION_DOMAIN = keccak256("PQGuardHub.v1.action");
    bytes32 public constant ROTATE_TAG = keccak256("PQGuardHub.v1.rotateRoot");
    uint256 public constant MONTH = 30 days;
    uint256 public constant MAX_MONTHS = 120;
    uint256 public constant MAX_DEPTH = 32;

    IERC20Min public immutable feeToken;
    address public owner;
    address public pendingOwner;
    address public treasury;
    uint256 public pricePerMonth;

    mapping(address => bytes32) public rootOf;
    mapping(address => uint64) public licenseUntil;
    mapping(bytes32 => mapping(uint256 => uint256)) private _used;

    uint256 private _lock = 1;

    error NotOwner();
    error NotPendingOwner();
    error ZeroValue();
    error NotRegistered();
    error AlreadyRegistered();
    error BadMonths();
    error TransferFailed();
    error FeeShortfall();
    error LicenseExpired();
    error BadProof();
    error BadIndex();
    error KeyAlreadyUsed();
    error BadSignature();
    error Reentrancy();

    event ProjectRegistered(address indexed project, bytes32 root);
    event LicensePurchased(address indexed project, address indexed payer, uint256 months, uint256 cost, uint64 validUntil);
    event ActionAuthorized(address indexed project, bytes32 indexed actionHash, uint32 index);
    event RootRotated(address indexed project, bytes32 oldRoot, bytes32 newRoot);
    event PriceChanged(uint256 newPricePerMonth);
    event TreasuryChanged(address newTreasury);
    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(address feeToken_, address treasury_, uint256 pricePerMonth_) {
        if (feeToken_ == address(0) || treasury_ == address(0) || pricePerMonth_ == 0) revert ZeroValue();
        if (feeToken_.code.length == 0) revert ZeroValue();
        feeToken = IERC20Min(feeToken_);
        treasury = treasury_;
        pricePerMonth = pricePerMonth_;
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    function registerProject(bytes32 root) external {
        if (root == bytes32(0)) revert ZeroValue();
        if (rootOf[msg.sender] != bytes32(0)) revert AlreadyRegistered();
        rootOf[msg.sender] = root;
        emit ProjectRegistered(msg.sender, root);
    }

    function buyLicense(address project, uint256 months_) external nonReentrant {
        if (rootOf[project] == bytes32(0)) revert NotRegistered();
        if (months_ == 0 || months_ > MAX_MONTHS) revert BadMonths();

        uint256 cost = pricePerMonth * months_;
        address t = treasury;
        uint256 balBefore = feeToken.balanceOf(t);
        _pull(msg.sender, t, cost);
        if (feeToken.balanceOf(t) - balBefore < cost) revert FeeShortfall();

        uint256 current = licenseUntil[project];
        uint256 base = current > block.timestamp ? current : block.timestamp;
        uint64 validUntil = uint64(base + months_ * MONTH);
        licenseUntil[project] = validUntil;
        emit LicensePurchased(project, msg.sender, months_, cost, validUntil);
    }

    function hasValidLicense(address project) external view returns (bool) {
        return licenseUntil[project] >= block.timestamp;
    }

    function verifyAndConsume(bytes32 actionHash, PQSig calldata sig) external {
        _verifyAndConsume(msg.sender, actionHash, sig);
        emit ActionAuthorized(msg.sender, actionHash, sig.index);
    }

    function rotateRoot(bytes32 newRoot, PQSig calldata sig) external {
        if (newRoot == bytes32(0)) revert ZeroValue();
        bytes32 oldRoot = rootOf[msg.sender];
        _verifyAndConsume(msg.sender, keccak256(abi.encode(ROTATE_TAG, newRoot)), sig);
        rootOf[msg.sender] = newRoot;
        emit RootRotated(msg.sender, oldRoot, newRoot);
    }

    function isKeyUsed(address project, uint32 index) external view returns (bool) {
        return _used[rootOf[project]][index >> 8] & (uint256(1) << (index & 255)) != 0;
    }

    function _verifyAndConsume(address project, bytes32 actionHash, PQSig calldata sig) internal {
        bytes32 root = rootOf[project];
        if (root == bytes32(0)) revert NotRegistered();
        if (licenseUntil[project] < block.timestamp) revert LicenseExpired();

        uint256 depth = sig.proof.length;
        if (depth > MAX_DEPTH) revert BadProof();
        if (uint256(sig.index) >= (uint256(1) << depth)) revert BadIndex();

        uint256 wordIdx = sig.index >> 8;
        uint256 bitMask = uint256(1) << (sig.index & 255);
        uint256 word = _used[root][wordIdx];
        if (word & bitMask != 0) revert KeyAlreadyUsed();

        bytes32 digest = keccak256(abi.encode(ACTION_DOMAIN, block.chainid, address(this), project, actionHash, sig.index));

        bytes32[512] memory pk;
        for (uint256 i = 0; i < 256; ++i) {
            bytes32 h = keccak256(abi.encodePacked(sig.revealed[i]));
            if (((uint256(digest) >> (255 - i)) & 1) == 0) {
                pk[2 * i] = h;
                pk[2 * i + 1] = sig.other[i];
            } else {
                pk[2 * i] = sig.other[i];
                pk[2 * i + 1] = h;
            }
        }

        bytes32 node = keccak256(abi.encodePacked(bytes1(0x00), keccak256(abi.encodePacked(pk))));
        uint256 idx = sig.index;
        for (uint256 l = 0; l < depth; ++l) {
            bytes32 sibling = sig.proof[l];
            node = (idx & 1) == 0
                ? keccak256(abi.encodePacked(bytes1(0x01), node, sibling))
                : keccak256(abi.encodePacked(bytes1(0x01), sibling, node));
            idx >>= 1;
        }
        if (node != root) revert BadSignature();

        _used[root][wordIdx] = word | bitMask;
    }

    function setPricePerMonth(uint256 newPrice) external onlyOwner {
        if (newPrice == 0) revert ZeroValue();
        pricePerMonth = newPrice;
        emit PriceChanged(newPrice);
    }

    function setTreasury(address newTreasury) external onlyOwner {
        if (newTreasury == address(0)) revert ZeroValue();
        treasury = newTreasury;
        emit TreasuryChanged(newTreasury);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroValue();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function _pull(address from, address to, uint256 amount) private {
        (bool ok, bytes memory ret) =
            address(feeToken).call(abi.encodeCall(IERC20Min.transferFrom, (from, to, amount)));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
