// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Historical (block-based) view of a token structure. Voting contracts read membership and weight
/// at a snapshot block so that enrolments or removals during a vote cannot change who votes or how much.
interface IHierarchyTokenStructureSnapshots {
    function hasMemberAt(address account, bytes32 contextId, uint256 blockNumber) external view returns (bool);
    function memberVotingWeightAt(address account, bytes32 contextId, uint256 blockNumber)
        external
        view
        returns (uint256);
    function totalVotingWeightAt(bytes32 contextId, uint256 blockNumber) external view returns (uint256);
}
