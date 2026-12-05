# ParufixKI-Token.sol
PARUFYX – ERC20-Governance-Token (ERC20Votes) mit Timelock-Governor auf Basis von OpenZeppelin v5
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Lamport-Einmalsignatur + Merkle-Beweis (hash-basiert, quantenresistent).
struct PQSig {
    uint32 index;
    bytes32[256] revealed;
    bytes32[256] other;
    bytes32[] proof;
}

interface IPQGuardHub {
    function registerProject(bytes32 root) external;
    function verifyAndConsume(bytes32 actionHash, PQSig calldata sig) external;
    function rotateRoot(bytes32 newRoot, PQSig calldata sig) external;
    function hasValidLicense(address project) external view returns (bool);
}
