// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

interface IHierarchyVotingRules {
    struct ProposalValidation {
        address proposer;
        address structure;
        bytes32 contextId;
        bytes32 actionId;
        address[] targets;
        uint256[] values;
        bytes[] calldatas;
    }

    function votingPeriod(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint64);

    function approvalThresholdBps(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256);

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256);

    function validateProposal(ProposalValidation calldata proposal) external view returns (bool);

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (bool);

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (uint256);
}
