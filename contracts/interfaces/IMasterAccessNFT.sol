// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

interface IMasterAccessNFT {
    function isSupportedStructure(address structure) external view returns (bool);
    function canGovern(address account, address structure) external view returns (bool);
    function tokenCanGovern(uint256 tokenId, address structure) external view returns (bool);
}
