// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @notice PARUFYX KI Token (KIT): Nutzungs-Token fuer KI-Dienste und Lizenzgebuehren.
/// Feste Menge, kein Nachmint, kein Owner, keine Pause-Funktion.
contract KIToken is ERC20, ERC20Permit {
    constructor(address treasury, uint256 supply)
        ERC20("PARUFYX KI Token", "KIT")
        ERC20Permit("PARUFYX KI Token")
    {
        require(treasury != address(0) && supply > 0, "bad args");
        _mint(treasury, supply);
    }
}
