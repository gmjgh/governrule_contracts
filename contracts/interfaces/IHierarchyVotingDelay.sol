// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Optional extension for rule contracts: seconds between proposal creation and the start of voting.
interface IHierarchyVotingDelay {
    function votingDelay(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint64);
}
