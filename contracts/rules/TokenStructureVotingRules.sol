// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IHierarchyTokenStructure} from "../interfaces/IHierarchyTokenStructure.sol";
import {IHierarchyVotingRules} from "../interfaces/IHierarchyVotingRules.sol";
import {IHierarchyTokenStructureSnapshots} from "../interfaces/IHierarchyTokenStructureSnapshots.sol";
import {IHierarchyVotingDelay} from "../interfaces/IHierarchyVotingDelay.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";

/// @dev Optional on a structure: how many members a unit has.
interface IMemberCount {
    function memberCount(bytes32 contextId) external view returns (uint256);
}

/// @notice Configurable rulebook for any structure implementing IHierarchyTokenStructure.
/// @dev When the structure also implements IHierarchyTokenStructureSnapshots (announced through ERC-165),
/// eligibility, weights and the quorum base are read at the proposal's snapshot block. Otherwise the live values
/// are used, which lets membership changes during a vote affect it; prefer snapshot-aware structures.
contract TokenStructureVotingRules is Ownable, IHierarchyVotingRules, IHierarchyVotingDelay {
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
    bool public immutable snapshotAware;
    mapping(bytes32 actionId => uint64) public votingDelays;
    mapping(bytes32 actionId => RuleConfig) public ruleConfigs;
    mapping(bytes32 actionId => mapping(address target => bool)) public allowedTargets;
    mapping(bytes32 actionId => mapping(address target => mapping(bytes4 selector => bool))) public allowedTargetSelectors;
    /// @notice The units (voting contexts) in which an action may be proposed. An action with none listed can be
    /// proposed in no unit, unless `anyContext` is set for it: otherwise the only member of a tiny unit could pass
    /// an action meant for the whole organisation, because quorum and weights are those of the chosen unit.
    mapping(bytes32 actionId => mapping(bytes32 contextId => bool)) public allowedContexts;
    mapping(bytes32 actionId => bool) public anyContext;
    /// @notice The fewest members the unit must have for the action to be proposed there. Quorum is a share of the
    /// unit's members, so without a floor the first members enrolled in a new or near-empty unit could pass the
    /// action alone. Needs a structure that reports member counts; 0 means no floor.
    mapping(bytes32 actionId => uint256) public minimumMembers;

    event RuleConfigured(bytes32 indexed actionId, RuleConfig config);
    event VotingDelaySet(bytes32 indexed actionId, uint64 delay);
    event ActionTargetSet(bytes32 indexed actionId, address indexed target, bool allowed);
    event ActionTargetSelectorSet(bytes32 indexed actionId, address indexed target, bytes4 indexed selector, bool allowed);
    event ActionContextSet(bytes32 indexed actionId, bytes32 indexed contextId, bool allowed);
    event ActionAnyContextSet(bytes32 indexed actionId, bool allowed);
    event MinimumMembersSet(bytes32 indexed actionId, uint256 members);

    error InvalidConfiguration();

    constructor(IHierarchyTokenStructure structureToken_, address initialOwner) Ownable(initialOwner) {
        if (address(structureToken_) == address(0)) revert InvalidConfiguration();
        structureToken = structureToken_;
        snapshotAware = _supportsSnapshots(address(structureToken_));
    }

    function setVotingDelay(bytes32 actionId, uint64 delay) external onlyOwner {
        votingDelays[actionId] = delay;
        emit VotingDelaySet(actionId, delay);
    }

    function votingDelay(address structure, bytes32, bytes32 actionId) external view returns (uint64) {
        if (structure != address(structureToken)) return 0;
        return votingDelays[actionId];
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

    function setActionContext(bytes32 actionId, bytes32 contextId, bool allowed) external onlyOwner {
        allowedContexts[actionId][contextId] = allowed;
        emit ActionContextSet(actionId, contextId, allowed);
    }

    /// @notice Lets an action be proposed in any unit, each unit deciding for itself (for example a unit's own
    /// minutes). Never set this for an action whose effect reaches beyond the proposing unit.
    function setActionAnyContext(bytes32 actionId, bool allowed) external onlyOwner {
        anyContext[actionId] = allowed;
        emit ActionAnyContextSet(actionId, allowed);
    }

    function setMinimumMembers(bytes32 actionId, uint256 members) external onlyOwner {
        minimumMembers[actionId] = members;
        emit MinimumMembersSet(actionId, members);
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

        // Called by HierarchyVoting at proposal time; the snapshot is the previous block.
        uint256 totalWeight = snapshotAware && block.number > 0
            ? IHierarchyTokenStructureSnapshots(address(structureToken)).totalVotingWeightAt(contextId, block.number - 1)
            : structureToken.totalVotingWeight(contextId);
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
        if (!anyContext[proposal.actionId] && !allowedContexts[proposal.actionId][proposal.contextId]) return false;
        uint256 floor = minimumMembers[proposal.actionId];
        if (floor > 0 && !proposal.atExecution) {
            try IMemberCount(address(structureToken)).memberCount(proposal.contextId) returns (uint256 members) {
                if (members < floor) return false;
            } catch {
                return false; // a floor that cannot be checked refuses the proposal
            }
        }
        if (
            !proposal.atExecution
                && structureToken.memberVotingWeight(proposal.proposer, proposal.contextId) < config.minimumProposerWeight
        ) {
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
        uint64 snapshotBlock
    ) external view returns (bool) {
        if (structure != address(structureToken) || !ruleConfigs[actionId].exists) return false;
        if (snapshotAware) {
            return IHierarchyTokenStructureSnapshots(address(structureToken)).hasMemberAt(voter, contextId, snapshotBlock);
        }
        return structureToken.hasMember(voter, contextId);
    }

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (uint256) {
        if (structure != address(structureToken) || !ruleConfigs[actionId].exists) return 0;
        if (snapshotAware) {
            return IHierarchyTokenStructureSnapshots(address(structureToken)).memberVotingWeightAt(
                voter, contextId, snapshotBlock
            );
        }
        return structureToken.memberVotingWeight(voter, contextId);
    }

    function _supportsSnapshots(address structure) internal view returns (bool) {
        try IERC165(structure).supportsInterface(type(IHierarchyTokenStructureSnapshots).interfaceId) returns (
            bool supported
        ) {
            return supported;
        } catch {
            return false;
        }
    }

    function _selector(bytes calldata callData) internal pure returns (bytes4 selector) {
        assembly {
            selector := calldataload(callData.offset)
        }
    }
}
