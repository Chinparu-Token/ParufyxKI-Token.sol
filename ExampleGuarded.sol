// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQSig} from "./IPQGuardHub.sol";
import {PQGuarded} from "./PQGuarded.sol";

contract ExampleGuarded is PQGuarded {
    address public admin;

    event AdminChanged(address indexed newAdmin);

    constructor(address hub, bytes32 pqRoot, address admin_) PQGuarded(hub, pqRoot) {
        admin = admin_;
    }

    function setAdmin(address newAdmin, PQSig calldata sig) external {
        _requirePQ(keccak256(abi.encode("setAdmin", newAdmin)), sig);
        admin = newAdmin;
        emit AdminChanged(newAdmin);
    }
}
