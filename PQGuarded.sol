// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQSig, IPQGuardHub} from "./IPQGuardHub.sol";

abstract contract PQGuarded {
    IPQGuardHub public immutable pqHub;

    constructor(address hub, bytes32 pqRoot) {
        pqHub = IPQGuardHub(hub);
        IPQGuardHub(hub).registerProject(pqRoot);
    }

    function _requirePQ(bytes32 actionHash, PQSig calldata sig) internal {
        pqHub.verifyAndConsume(actionHash, sig);
    }

    function rotatePQRoot(bytes32 newRoot, PQSig calldata sig) external {
        pqHub.rotateRoot(newRoot, sig);
    }
}
