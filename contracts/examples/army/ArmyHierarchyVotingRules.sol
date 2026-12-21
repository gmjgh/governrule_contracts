// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IHierarchyVotingRules} from "../../interfaces/IHierarchyVotingRules.sol";
import {MasterAccessNFT} from "../../MasterAccessNFT.sol";
import {UkrainianArmyRanks} from "./UkrainianArmyRanks.sol";

contract ArmyHierarchyVotingRules is Ownable, IHierarchyVotingRules {
    bytes32 public constant ACTION_FIRE_DIRECT_OFFICER = keccak256("ARMY_FIRE_DIRECT_OFFICER");
    bytes32 public constant ACTION_ADD_MASTER_HOLDER = keccak256("ARMY_ADD_MASTER_HOLDER");
    bytes32 public constant ACTION_REMOVE_MASTER_HOLDER = keccak256("ARMY_REMOVE_MASTER_HOLDER");

    uint256 public constant BPS_DENOMINATOR = 10_000;

    UkrainianArmyRanks public immutable army;
    MasterAccessNFT public immutable masterAccess;

    uint64 public fireOfficerVotingPeriod;
    uint64 public masterAccessVotingPeriod;
    uint256 public fireOfficerQuorumBps;
    uint256 public masterAccessQuorumBps;
    uint256 public fireOfficerApprovalBps;
    uint256 public masterAccessApprovalBps;

    event RuleConfigUpdated(
        uint64 fireOfficerVotingPeriod,
        uint64 masterAccessVotingPeriod,
        uint256 fireOfficerQuorumBps,
        uint256 masterAccessQuorumBps,
        uint256 fireOfficerApprovalBps,
        uint256 masterAccessApprovalBps
    );

    error InvalidConfiguration();

    constructor(
        UkrainianArmyRanks army_,
        MasterAccessNFT masterAccess_,
        address initialOwner
    ) Ownable(initialOwner) {
        if (address(army_) == address(0) || address(masterAccess_) == address(0)) revert InvalidConfiguration();
        army = army_;
        masterAccess = masterAccess_;

        fireOfficerVotingPeriod = 3 days;
        masterAccessVotingPeriod = 7 days;
        fireOfficerQuorumBps = 5_000;
        masterAccessQuorumBps = 4_000;
        fireOfficerApprovalBps = 6_667;
        masterAccessApprovalBps = 6_000;
    }

    function setRuleConfig(
        uint64 fireOfficerVotingPeriod_,
        uint64 masterAccessVotingPeriod_,
        uint256 fireOfficerQuorumBps_,
        uint256 masterAccessQuorumBps_,
        uint256 fireOfficerApprovalBps_,
        uint256 masterAccessApprovalBps_
    ) external onlyOwner {
        if (
            fireOfficerVotingPeriod_ == 0 || masterAccessVotingPeriod_ == 0
                || fireOfficerQuorumBps_ > BPS_DENOMINATOR || masterAccessQuorumBps_ > BPS_DENOMINATOR
                || fireOfficerApprovalBps_ > BPS_DENOMINATOR || masterAccessApprovalBps_ > BPS_DENOMINATOR
        ) {
            revert InvalidConfiguration();
        }

        fireOfficerVotingPeriod = fireOfficerVotingPeriod_;
        masterAccessVotingPeriod = masterAccessVotingPeriod_;
        fireOfficerQuorumBps = fireOfficerQuorumBps_;
        masterAccessQuorumBps = masterAccessQuorumBps_;
        fireOfficerApprovalBps = fireOfficerApprovalBps_;
        masterAccessApprovalBps = masterAccessApprovalBps_;

        emit RuleConfigUpdated(
            fireOfficerVotingPeriod_,
            masterAccessVotingPeriod_,
            fireOfficerQuorumBps_,
            masterAccessQuorumBps_,
            fireOfficerApprovalBps_,
            masterAccessApprovalBps_
        );
    }

    function officerContext(uint256 officerTokenId) external pure returns (bytes32) {
        return bytes32(officerTokenId);
    }

    function votingPeriod(address structure, bytes32, bytes32 actionId) external view returns (uint64) {
        if (structure != address(army)) return 0;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) return fireOfficerVotingPeriod;
        if (_isMasterAccessAction(actionId)) return masterAccessVotingPeriod;
        return 0;
    }

    function approvalThresholdBps(address structure, bytes32, bytes32 actionId) external view returns (uint256) {
        if (structure != address(army)) return BPS_DENOMINATOR + 1;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) return fireOfficerApprovalBps;
        if (_isMasterAccessAction(actionId)) return masterAccessApprovalBps;
        return BPS_DENOMINATOR + 1;
    }

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256) {
        if (structure != address(army)) return type(uint256).max;

        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return _quorumFrom(army.memberCount(contextId), fireOfficerQuorumBps);
        }

        if (_isMasterAccessAction(actionId)) {
            return _quorumFrom(army.totalVotingWeight(bytes32(0)), masterAccessQuorumBps);
        }

        return type(uint256).max;
    }

    function validateProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        external
        view
        returns (bool)
    {
        if (
            proposal.structure != address(army) || proposal.targets.length != 1 || proposal.values.length != 1
                || proposal.calldatas.length != 1 || proposal.values[0] != 0 || proposal.calldatas[0].length < 4
        ) {
            return false;
        }

        if (proposal.actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return _validFireDirectOfficerProposal(proposal);
        }

        if (proposal.actionId == ACTION_ADD_MASTER_HOLDER) {
            return _validAddMasterHolderProposal(proposal);
        }

        if (proposal.actionId == ACTION_REMOVE_MASTER_HOLDER) {
            return _validRemoveMasterHolderProposal(proposal);
        }

        return false;
    }

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (bool) {
        if (structure != address(army)) return false;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return army.wasDirectSubordinateAt(voter, uint256(contextId), snapshotBlock);
        }
        if (_isMasterAccessAction(actionId)) {
            return army.highestRankOfAt(voter, snapshotBlock) != UkrainianArmyRanks.Rank.Unset;
        }
        return false;
    }

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (uint256) {
        if (structure != address(army)) return 0;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return army.wasDirectSubordinateAt(voter, uint256(contextId), snapshotBlock) ? 1 : 0;
        }
        if (_isMasterAccessAction(actionId)) {
            return uint8(army.highestRankOfAt(voter, snapshotBlock));
        }
        return 0;
    }

    function _isMasterAccessAction(bytes32 actionId) internal pure returns (bool) {
        return actionId == ACTION_ADD_MASTER_HOLDER || actionId == ACTION_REMOVE_MASTER_HOLDER;
    }

    function _validFireDirectOfficerProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        uint256 officerTokenId = uint256(proposal.contextId);
        return officerTokenId != 0 && army.isDirectSubordinate(proposal.proposer, officerTokenId)
            && proposal.targets[0] == address(army)
            && _selector(proposal.calldatas[0]) == UkrainianArmyRanks.revokeRank.selector
            && _uint256Argument(proposal.calldatas[0], 0) == officerTokenId;
    }

    function _validAddMasterHolderProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        return army.highestRankOf(proposal.proposer) != UkrainianArmyRanks.Rank.Unset
            && proposal.targets[0] == address(masterAccess)
            && _selector(proposal.calldatas[0]) == MasterAccessNFT.mint.selector
            && _uint256Argument(proposal.calldatas[0], 1) == 0
            && _addressArrayArgumentIsSingle(proposal.calldatas[0], 2, address(army));
    }

    function _validRemoveMasterHolderProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        return army.highestRankOf(proposal.proposer) != UkrainianArmyRanks.Rank.Unset
            && proposal.targets[0] == address(masterAccess)
            && _selector(proposal.calldatas[0]) == MasterAccessNFT.burn.selector
            && _tokenIsArmyScopedMaster(_uint256Argument(proposal.calldatas[0], 0));
    }

    function _quorumFrom(uint256 totalWeight, uint256 quorumBps) internal pure returns (uint256) {
        if (totalWeight == 0) return 1;
        uint256 quorum = (totalWeight * quorumBps + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        return quorum == 0 ? 1 : quorum;
    }

    function _selector(bytes calldata callData) internal pure returns (bytes4 selector) {
        assembly {
            selector := calldataload(callData.offset)
        }
    }

    function _uint256Argument(bytes calldata callData, uint256 index) internal pure returns (uint256 value) {
        if (callData.length < 4 + (index + 1) * 32) return type(uint256).max;
        assembly {
            value := calldataload(add(add(callData.offset, 4), mul(index, 32)))
        }
    }

    function _addressArrayArgumentIsSingle(
        bytes calldata callData,
        uint256 index,
        address needle
    ) internal pure returns (bool) {
        uint256 offset = _uint256Argument(callData, index);
        if (offset == type(uint256).max) return false;

        uint256 lengthPosition = 4 + offset;
        if (callData.length < lengthPosition + 32) return false;

        uint256 length;
        assembly {
            length := calldataload(add(callData.offset, lengthPosition))
        }

        uint256 elementsPosition = lengthPosition + 32;
        if (length > (type(uint256).max - elementsPosition) / 32) return false;
        if (callData.length < elementsPosition + length * 32) return false;

        if (length != 1) return false;

        uint256 word;
        assembly {
            word := calldataload(add(callData.offset, elementsPosition))
        }

        return address(uint160(word)) == needle;
    }

    function _tokenIsArmyScopedMaster(uint256 tokenId) internal view returns (bool) {
        if (tokenId == type(uint256).max) return false;

        try masterAccess.ownerOf(tokenId) returns (address holder) {
            holder;
        } catch {
            return false;
        }

        if (masterAccess.hasGlobalScope(tokenId)) return false;

        try masterAccess.tokenScopes(tokenId) returns (address[] memory scopes) {
            return scopes.length == 1 && scopes[0] == address(army);
        } catch {
            return false;
        }
    }
}
