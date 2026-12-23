// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {NoncesUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/NoncesUpgradeable.sol";
import {ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ContextUpgradeable.sol";
import {ERC2771ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/metatx/ERC2771ContextUpgradeable.sol";
import {IHierarchyVotingRules} from "./interfaces/IHierarchyVotingRules.sol";
import {IHierarchyVotingDelay} from "./interfaces/IHierarchyVotingDelay.sol";
import {HistoryWriter} from "./core/HistoryWriter.sol";

/// @notice Generic propose / vote / execute engine for hierarchy-aware structures.
/// @dev Gasless use: a voter can sign a ballot (EIP-712, `castVoteBySig`) that anyone relays, or send any call
/// through the trusted ERC-2771 forwarder. Rule contracts may implement IHierarchyVotingDelay to open voting later
/// than proposal creation.
/// Upgradeable (UUPS behind an ERC-1967 proxy). An upgrade is authorised either by an UPGRADER_ROLE holder or by
/// this contract itself, which means a passed proposal can upgrade the engine that executed it.
contract HierarchyVoting is
    Initializable,
    ReentrancyGuard,
    AccessControlUpgradeable,
    EIP712Upgradeable,
    NoncesUpgradeable,
    ERC2771ContextUpgradeable,
    UUPSUpgradeable,
    HistoryWriter
{
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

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

    bytes32 public constant BALLOT_TYPEHASH =
        keccak256("Ballot(uint256 proposalId,uint8 support,address voter,uint256 nonce,string reason)");

    uint256 private _nextProposalId;

    mapping(uint256 proposalId => Proposal) public proposals;
    mapping(uint256 proposalId => ProposalCall[]) private _proposalCalls;
    mapping(uint256 proposalId => mapping(address voter => bool)) public hasVoted;
    /// Pairs of (structure, rules) that a proposal may use. The rules contract decides quorum, threshold, voting
    /// period and who may vote, so a proposal may only use a pair that governance approved. Without this list anyone
    /// could bring a rules contract with quorum 0 and pass anything the engine is allowed to call.
    mapping(address structure => mapping(address rules => bool)) public approvedRules;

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
    event RulesApprovalSet(address indexed structure, address indexed rules, bool approved);

    error InvalidProposal();
    error RulesNotApproved(address structure, address rules);
    error InvalidVote();
    error ProposalNotActive();
    error ProposalNotExecutable();
    error AlreadyVoted();
    error NoVotingPower();
    error CallFailed(uint256 index, bytes returndata);
    error NotProposer();
    error InvalidExecutionValue(uint256 expected, uint256 actual);

    error InvalidSignature();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address trustedForwarder) ERC2771ContextUpgradeable(trustedForwarder) {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        __AccessControl_init();
        __EIP712_init("HierarchyVoting", "1");
        __Nonces_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
        _nextProposalId = 1;
    }

    receive() external payable {}

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    /// Approves or withdraws a (structure, rules) pair. The admin sets the first pairs at deployment; once the admin
    /// role is given up, only a passed proposal (this contract calling itself) can change the list.
    function setRulesApproved(address structure, address rules, bool approved) external {
        if (_msgSender() != address(this) && !hasRole(DEFAULT_ADMIN_ROLE, _msgSender())) {
            revert AccessControlUnauthorizedAccount(_msgSender(), DEFAULT_ADMIN_ROLE);
        }
        approvedRules[structure][rules] = approved;
        emit RulesApprovalSet(structure, rules, approved);
    }

    function proposalCount() external view returns (uint256) {
        return _nextProposalId - 1;
    }

    function propose(ProposeInput calldata input) external returns (uint256 proposalId) {
        address proposer = _msgSender();
        if (
            input.targets.length == 0 || input.targets.length != input.values.length
                || input.targets.length != input.calldatas.length
        ) {
            revert InvalidProposal();
        }
        if (!approvedRules[input.structure][address(input.rules)]) {
            revert RulesNotApproved(input.structure, address(input.rules));
        }
        if (!input.rules
                .validateProposal(
                    IHierarchyVotingRules.ProposalValidation({
                        proposer: proposer,
                        structure: input.structure,
                        contextId: input.contextId,
                        actionId: input.actionId,
                        targets: input.targets,
                        values: input.values,
                        calldatas: input.calldatas,
                        atExecution: false
                    })
                )) {
            revert InvalidProposal();
        }

        uint64 period = input.rules.votingPeriod(input.structure, input.contextId, input.actionId);
        uint256 thresholdBps = input.rules.approvalThresholdBps(input.structure, input.contextId, input.actionId);
        if (period == 0 || thresholdBps > BPS_DENOMINATOR) revert InvalidProposal();

        proposalId = _nextProposalId++;
        Proposal storage proposal = proposals[proposalId];
        proposal.proposer = proposer;
        proposal.structure = input.structure;
        proposal.rules = input.rules;
        proposal.contextId = input.contextId;
        proposal.actionId = input.actionId;
        proposal.voteStart = uint64(block.timestamp) + _votingDelay(input);
        proposal.voteEnd = proposal.voteStart + period;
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
            proposer,
            input.structure,
            address(input.rules),
            input.contextId,
            input.actionId,
            proposal.voteStart,
            proposal.voteEnd,
            proposal.snapshotBlock,
            input.description
        );
        _logHistory(
            keccak256("proposal.created"),
            bytes32(proposalId),
            input.actionId,
            _keys2(_accountKey(proposer), _unitKey(input.contextId))
        );
    }

    function castVote(uint256 proposalId, uint8 support, string calldata reason) external returns (uint256 weight) {
        return _castVote(proposalId, support, _msgSender(), reason);
    }

    /// @notice Relay a ballot signed by `voter`. Works for plain keys and ERC-1271 smart accounts.
    function castVoteBySig(
        uint256 proposalId,
        uint8 support,
        address voter,
        string calldata reason,
        bytes calldata signature
    ) external returns (uint256 weight) {
        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(BALLOT_TYPEHASH, proposalId, support, voter, _useNonce(voter), keccak256(bytes(reason)))
            )
        );
        if (!SignatureChecker.isValidSignatureNow(voter, digest, signature)) revert InvalidSignature();
        return _castVote(proposalId, support, voter, reason);
    }

    function _castVote(uint256 proposalId, uint8 support, address voter, string calldata reason)
        internal
        returns (uint256 weight)
    {
        Proposal storage proposal = proposals[proposalId];
        if (state(proposalId) != ProposalState.Active) revert ProposalNotActive();
        if (support > ABSTAIN) revert InvalidVote();
        if (hasVoted[proposalId][voter]) revert AlreadyVoted();
        if (!proposal.rules
                .canVote(voter, proposal.structure, proposal.contextId, proposal.actionId, proposal.snapshotBlock)) {
            revert InvalidVote();
        }

        weight = proposal.rules
            .votingPower(voter, proposal.structure, proposal.contextId, proposal.actionId, proposal.snapshotBlock);
        if (weight == 0) revert NoVotingPower();

        hasVoted[proposalId][voter] = true;
        if (support == AGAINST) {
            proposal.againstVotes += weight;
        } else if (support == FOR) {
            proposal.forVotes += weight;
        } else {
            proposal.abstainVotes += weight;
        }

        emit VoteCast(proposalId, voter, support, weight, reason);
        _logHistory(
            keccak256("vote.cast"),
            bytes32(proposalId),
            bytes32(uint256(support)),
            _keys1(_accountKey(voter)) // per-proposal tallies are already in the proposal itself
        );
    }

    function execute(uint256 proposalId) external payable nonReentrant {
        if (state(proposalId) != ProposalState.Succeeded) revert ProposalNotExecutable();
        Proposal storage proposal = proposals[proposalId];
        if (msg.value != proposal.totalValue) revert InvalidExecutionValue(proposal.totalValue, msg.value);
        if (!_proposalStillValid(proposalId)) revert ProposalNotExecutable();
        // rules withdrawn after the proposal was made no longer let it pass
        if (!approvedRules[proposal.structure][address(proposal.rules)]) {
            revert RulesNotApproved(proposal.structure, address(proposal.rules));
        }

        proposal.executed = true;
        ProposalCall[] storage calls = _proposalCalls[proposalId];
        for (uint256 i = 0; i < calls.length; ++i) {
            ProposalCall storage proposalCall = calls[i];
            (bool success, bytes memory returndata) =
                proposalCall.target.call{value: proposalCall.value}(proposalCall.data);
            if (!success) revert CallFailed(i, returndata);
        }

        emit ProposalExecuted(proposalId);
        _logHistory(
            keccak256("proposal.executed"), bytes32(proposalId), proposal.actionId, _keys1(_unitKey(proposal.contextId))
        );
    }

    function cancel(uint256 proposalId) external {
        Proposal storage proposal = proposals[proposalId];
        if (_msgSender() != proposal.proposer) revert NotProposer();
        if (proposal.executed || proposal.canceled) revert InvalidProposal();
        // once voting has ended the decision belongs to the members, not to the proposer
        if (block.timestamp > proposal.voteEnd) revert ProposalNotActive();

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
        // a proposal whose rules governance has since withdrawn can no longer be executed
        if (!approvedRules[proposal.structure][address(proposal.rules)]) return ProposalState.Defeated;
        return ProposalState.Succeeded;
    }

    function _votingDelay(ProposeInput calldata input) internal view returns (uint64) {
        try IHierarchyVotingDelay(address(input.rules))
            .votingDelay(input.structure, input.contextId, input.actionId) returns (
            uint64 delay
        ) {
            return delay;
        } catch {
            return 0;
        }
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

        return proposal.rules
            .validateProposal(
                IHierarchyVotingRules.ProposalValidation({
                    proposer: proposal.proposer,
                    structure: proposal.structure,
                    contextId: proposal.contextId,
                    actionId: proposal.actionId,
                    targets: targets,
                    values: values,
                    calldatas: calldatas,
                    atExecution: true
                })
            );
    }

    function _authorizeUpgrade(address) internal view override {
        if (_msgSender() != address(this) && !hasRole(UPGRADER_ROLE, _msgSender())) {
            revert AccessControlUnauthorizedAccount(_msgSender(), UPGRADER_ROLE);
        }
    }

    function _msgSender() internal view override(ContextUpgradeable, ERC2771ContextUpgradeable) returns (address) {
        return ERC2771ContextUpgradeable._msgSender();
    }

    function _msgData() internal view override(ContextUpgradeable, ERC2771ContextUpgradeable) returns (bytes calldata) {
        return ERC2771ContextUpgradeable._msgData();
    }

    function _contextSuffixLength()
        internal
        view
        override(ContextUpgradeable, ERC2771ContextUpgradeable)
        returns (uint256)
    {
        return ERC2771ContextUpgradeable._contextSuffixLength();
    }
}
