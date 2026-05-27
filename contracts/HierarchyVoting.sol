// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IHierarchyVotingRules} from "./interfaces/IHierarchyVotingRules.sol";

contract HierarchyVoting is ReentrancyGuard {
    enum ProposalState {
        Pending,
        Active,
        Defeated,
        Succeeded,
        Executed,
        Canceled
    }

    struct Proposal {
        address proposer;
        address structure;
        IHierarchyVotingRules rules;
        bytes32 contextId;
        bytes32 actionId;
        uint64 voteStart;
        uint64 voteEnd;
        uint64 snapshotBlock;
        uint256 quorumVotes;
        uint256 approvalThresholdBps;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 abstainVotes;
        uint256 totalValue;
        bool executed;
        bool canceled;
        string description;
    }

    struct ProposalCall {
        address target;
        uint256 value;
        bytes data;
    }

    struct ProposeInput {
        address structure;
        IHierarchyVotingRules rules;
        bytes32 contextId;
        bytes32 actionId;
        address[] targets;
        uint256[] values;
        bytes[] calldatas;
        string description;
    }

    uint256 public constant AGAINST = 0;
    uint256 public constant FOR = 1;
    uint256 public constant ABSTAIN = 2;
    uint256 public constant BPS_DENOMINATOR = 10_000;

    uint256 private _nextProposalId = 1;

    mapping(uint256 proposalId => Proposal) public proposals;
    mapping(uint256 proposalId => ProposalCall[]) private _proposalCalls;
    mapping(uint256 proposalId => mapping(address voter => bool)) public hasVoted;

    event ProposalCreated(
        uint256 indexed proposalId,
        address indexed proposer,
        address indexed structure,
        address rules,
        bytes32 contextId,
        bytes32 actionId,
        uint64 voteStart,
        uint64 voteEnd,
        uint64 snapshotBlock,
        string description
    );
    event VoteCast(uint256 indexed proposalId, address indexed voter, uint8 support, uint256 weight, string reason);
    event ProposalExecuted(uint256 indexed proposalId);
    event ProposalCanceled(uint256 indexed proposalId);

    error InvalidProposal();
    error InvalidVote();
    error ProposalNotActive();
    error ProposalNotExecutable();
    error AlreadyVoted();
    error NoVotingPower();
    error CallFailed(uint256 index, bytes returndata);
    error NotProposer();
    error InvalidExecutionValue(uint256 expected, uint256 actual);

    receive() external payable {}

    function propose(ProposeInput calldata input) external returns (uint256 proposalId) {
        if (
            input.targets.length == 0 || input.targets.length != input.values.length
                || input.targets.length != input.calldatas.length
        ) {
            revert InvalidProposal();
        }
        if (
            !input.rules.validateProposal(
                IHierarchyVotingRules.ProposalValidation({
                    proposer: msg.sender,
                    structure: input.structure,
                    contextId: input.contextId,
                    actionId: input.actionId,
                    targets: input.targets,
                    values: input.values,
                    calldatas: input.calldatas
                })
            )
        ) {
            revert InvalidProposal();
        }

        uint64 period = input.rules.votingPeriod(input.structure, input.contextId, input.actionId);
        uint256 thresholdBps = input.rules.approvalThresholdBps(input.structure, input.contextId, input.actionId);
        if (period == 0 || thresholdBps > BPS_DENOMINATOR) revert InvalidProposal();

        proposalId = _nextProposalId++;
        Proposal storage proposal = proposals[proposalId];
        proposal.proposer = msg.sender;
        proposal.structure = input.structure;
        proposal.rules = input.rules;
        proposal.contextId = input.contextId;
        proposal.actionId = input.actionId;
        proposal.voteStart = uint64(block.timestamp);
        proposal.voteEnd = uint64(block.timestamp) + period;
        proposal.snapshotBlock = block.number == 0 ? 0 : uint64(block.number - 1);
        proposal.quorumVotes = input.rules.quorumVotes(input.structure, input.contextId, input.actionId);
        proposal.approvalThresholdBps = thresholdBps;
        proposal.description = input.description;

        for (uint256 i = 0; i < input.targets.length; ++i) {
            _proposalCalls[proposalId].push(
                ProposalCall({target: input.targets[i], value: input.values[i], data: input.calldatas[i]})
            );
            proposal.totalValue += input.values[i];
        }

        emit ProposalCreated(
            proposalId,
            msg.sender,
            input.structure,
            address(input.rules),
            input.contextId,
            input.actionId,
            proposal.voteStart,
            proposal.voteEnd,
            proposal.snapshotBlock,
            input.description
        );
    }

    function castVote(uint256 proposalId, uint8 support, string calldata reason) external returns (uint256 weight) {
        Proposal storage proposal = proposals[proposalId];
        if (state(proposalId) != ProposalState.Active) revert ProposalNotActive();
        if (support > ABSTAIN) revert InvalidVote();
        if (hasVoted[proposalId][msg.sender]) revert AlreadyVoted();
        if (
            !proposal.rules.canVote(
                msg.sender,
                proposal.structure,
                proposal.contextId,
                proposal.actionId,
                proposal.snapshotBlock
            )
        ) {
            revert InvalidVote();
        }

        weight = proposal.rules.votingPower(
            msg.sender,
            proposal.structure,
            proposal.contextId,
            proposal.actionId,
            proposal.snapshotBlock
        );
        if (weight == 0) revert NoVotingPower();

        hasVoted[proposalId][msg.sender] = true;
        if (support == AGAINST) {
            proposal.againstVotes += weight;
        } else if (support == FOR) {
            proposal.forVotes += weight;
        } else {
            proposal.abstainVotes += weight;
        }

        emit VoteCast(proposalId, msg.sender, support, weight, reason);
    }

    function execute(uint256 proposalId) external payable nonReentrant {
        if (state(proposalId) != ProposalState.Succeeded) revert ProposalNotExecutable();
        Proposal storage proposal = proposals[proposalId];
        if (msg.value != proposal.totalValue) revert InvalidExecutionValue(proposal.totalValue, msg.value);
        if (!_proposalStillValid(proposalId)) revert ProposalNotExecutable();

        proposal.executed = true;
        ProposalCall[] storage calls = _proposalCalls[proposalId];
        for (uint256 i = 0; i < calls.length; ++i) {
            ProposalCall storage proposalCall = calls[i];
            (bool success, bytes memory returndata) = proposalCall.target.call{value: proposalCall.value}(proposalCall.data);
            if (!success) revert CallFailed(i, returndata);
        }

        emit ProposalExecuted(proposalId);
    }

    function cancel(uint256 proposalId) external {
        Proposal storage proposal = proposals[proposalId];
        if (msg.sender != proposal.proposer) revert NotProposer();
        if (proposal.executed || proposal.canceled) revert InvalidProposal();

        proposal.canceled = true;
        emit ProposalCanceled(proposalId);
    }

    function proposalCalls(uint256 proposalId) external view returns (ProposalCall[] memory) {
        return _proposalCalls[proposalId];
    }

    function state(uint256 proposalId) public view returns (ProposalState) {
        Proposal storage proposal = proposals[proposalId];
        if (proposal.proposer == address(0)) revert InvalidProposal();
        if (proposal.executed) return ProposalState.Executed;
        if (proposal.canceled) return ProposalState.Canceled;
        if (block.timestamp < proposal.voteStart) return ProposalState.Pending;
        if (block.timestamp <= proposal.voteEnd) return ProposalState.Active;
        if (!_quorumReached(proposal) || !_voteSucceeded(proposal)) return ProposalState.Defeated;
        return ProposalState.Succeeded;
    }

    function _quorumReached(Proposal storage proposal) internal view returns (bool) {
        return proposal.forVotes + proposal.againstVotes + proposal.abstainVotes >= proposal.quorumVotes;
    }

    function _voteSucceeded(Proposal storage proposal) internal view returns (bool) {
        uint256 decisiveVotes = proposal.forVotes + proposal.againstVotes;
        if (decisiveVotes == 0) return false;
        return proposal.forVotes * BPS_DENOMINATOR >= decisiveVotes * proposal.approvalThresholdBps;
    }

    function _proposalStillValid(uint256 proposalId) internal view returns (bool) {
        Proposal storage proposal = proposals[proposalId];
        ProposalCall[] storage calls = _proposalCalls[proposalId];

        address[] memory targets = new address[](calls.length);
        uint256[] memory values = new uint256[](calls.length);
        bytes[] memory calldatas = new bytes[](calls.length);

        for (uint256 i = 0; i < calls.length; ++i) {
            ProposalCall storage proposalCall = calls[i];
            targets[i] = proposalCall.target;
            values[i] = proposalCall.value;
            calldatas[i] = proposalCall.data;
        }

        return proposal.rules.validateProposal(
            IHierarchyVotingRules.ProposalValidation({
                proposer: proposal.proposer,
                structure: proposal.structure,
                contextId: proposal.contextId,
                actionId: proposal.actionId,
                targets: targets,
                values: values,
                calldatas: calldatas
            })
        );
    }
}
