// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IHierarchyTokenStructure} from "../interfaces/IHierarchyTokenStructure.sol";
import {IHierarchyVotingRules} from "../interfaces/IHierarchyVotingRules.sol";

contract TokenStructureVotingRules is Ownable, IHierarchyVotingRules {
    struct RuleConfig {
        bool exists;
        bool restrictTargets;
        bool restrictSelectors;
        uint64 votingPeriod;
        uint256 quorumBps;
        uint256 approvalThresholdBps;
        uint256 minimumProposerWeight;
    }

    uint256 public constant BPS_DENOMINATOR = 10_000;

    IHierarchyTokenStructure public immutable structureToken;
    mapping(bytes32 actionId => RuleConfig) public ruleConfigs;
    mapping(bytes32 actionId => mapping(address target => bool)) public allowedTargets;
    mapping(bytes32 actionId => mapping(address target => mapping(bytes4 selector => bool))) public allowedTargetSelectors;

    event RuleConfigured(bytes32 indexed actionId, RuleConfig config);
    event ActionTargetSet(bytes32 indexed actionId, address indexed target, bool allowed);
    event ActionTargetSelectorSet(bytes32 indexed actionId, address indexed target, bytes4 indexed selector, bool allowed);

    error InvalidConfiguration();

    constructor(IHierarchyTokenStructure structureToken_, address initialOwner) Ownable(initialOwner) {
        if (address(structureToken_) == address(0)) revert InvalidConfiguration();
        structureToken = structureToken_;
    }

    function configureRule(bytes32 actionId, RuleConfig calldata config) external onlyOwner {
        if (
            config.votingPeriod == 0 || config.quorumBps > BPS_DENOMINATOR
                || config.approvalThresholdBps > BPS_DENOMINATOR
        ) {
            revert InvalidConfiguration();
        }

        ruleConfigs[actionId] = config;
        emit RuleConfigured(actionId, config);
    }

    function setActionTarget(bytes32 actionId, address target, bool allowed) external onlyOwner {
        allowedTargets[actionId][target] = allowed;
        emit ActionTargetSet(actionId, target, allowed);
    }

    function setActionTargetSelector(
        bytes32 actionId,
        address target,
        bytes4 selector,
        bool allowed
    ) external onlyOwner {
        allowedTargetSelectors[actionId][target][selector] = allowed;
        emit ActionTargetSelectorSet(actionId, target, selector, allowed);
    }

    function votingPeriod(address structure, bytes32, bytes32 actionId) external view returns (uint64) {
        if (structure != address(structureToken)) return 0;
        return ruleConfigs[actionId].votingPeriod;
    }

    function approvalThresholdBps(address structure, bytes32, bytes32 actionId) external view returns (uint256) {
        if (structure != address(structureToken)) return BPS_DENOMINATOR + 1;
        RuleConfig memory config = ruleConfigs[actionId];
        return config.exists ? config.approvalThresholdBps : BPS_DENOMINATOR + 1;
    }

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256) {
        if (structure != address(structureToken)) return type(uint256).max;
        RuleConfig memory config = ruleConfigs[actionId];
        if (!config.exists) return type(uint256).max;

        uint256 totalWeight = structureToken.totalVotingWeight(contextId);
        if (totalWeight == 0) return 1;

        uint256 quorum = (totalWeight * config.quorumBps + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        return quorum == 0 ? 1 : quorum;
    }

    function validateProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        external
        view
        returns (bool)
    {
        if (proposal.structure != address(structureToken) || proposal.targets.length == 0) return false;

        RuleConfig memory config = ruleConfigs[proposal.actionId];
        if (!config.exists) return false;
        if (structureToken.memberVotingWeight(proposal.proposer, proposal.contextId) < config.minimumProposerWeight) {
            return false;
        }

        if (config.restrictTargets) {
            for (uint256 i = 0; i < proposal.targets.length; ++i) {
                if (!allowedTargets[proposal.actionId][proposal.targets[i]]) return false;
            }
        }
        if (config.restrictSelectors) {
            if (proposal.targets.length != proposal.calldatas.length) return false;
            for (uint256 i = 0; i < proposal.targets.length; ++i) {
                if (proposal.calldatas[i].length < 4) return false;
                if (
                    !allowedTargetSelectors[proposal.actionId][proposal.targets[i]][_selector(proposal.calldatas[i])]
                ) {
                    return false;
                }
            }
        }

        return true;
    }

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64
    ) external view returns (bool) {
        return structure == address(structureToken) && ruleConfigs[actionId].exists
            && structureToken.hasMember(voter, contextId);
    }

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64
    ) external view returns (uint256) {
        if (structure != address(structureToken) || !ruleConfigs[actionId].exists) return 0;
        return structureToken.memberVotingWeight(voter, contextId);
    }

    function _selector(bytes calldata callData) internal pure returns (bytes4 selector) {
        assembly {
            selector := calldataload(callData.offset)
        }
    }
}
