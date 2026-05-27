// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

interface IHierarchyTokenStructure {
    function hasMember(address account, bytes32 contextId) external view returns (bool);
    function memberVotingWeight(address account, bytes32 contextId) external view returns (uint256);
    function memberCount(bytes32 contextId) external view returns (uint256);
    function totalVotingWeight(bytes32 contextId) external view returns (uint256);
}
