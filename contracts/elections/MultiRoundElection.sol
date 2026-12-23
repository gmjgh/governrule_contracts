// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {DistinctAddresses} from "../libraries/DistinctAddresses.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ContextUpgradeable.sol";
import {ERC2771ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/metatx/ERC2771ContextUpgradeable.sol";
import {IHierarchyTokenStructureSnapshots} from "../interfaces/IHierarchyTokenStructureSnapshots.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";

/// @title MultiRoundElection
/// @notice Candidate elections with a turnout check, a first round measured against the whole electorate and a
/// runoff between the two leaders measured against the votes cast. Fits rules such as: "the vote is valid when more
/// than 50% of eligible voters take part; round 1 needs more than 50% of eligible voters; otherwise the top two
/// meet in a runoff seven days later, which needs more than 50% of the votes cast".
/// @dev Weights come from a snapshot-aware structure (for example OrgStructure with group quotas), read at the block
/// before the election was created. `CommitReveal` hides choices until voting closes, but each reveal is linked to
/// the voter's address. A zero-knowledge ballot that removes that link is a separate, later module.
contract MultiRoundElection is
    Initializable,
    AccessControlUpgradeable,
    ERC2771ContextUpgradeable,
    UUPSUpgradeable,
    HistoryWriter
{
    bytes32 public constant ORGANISER_ROLE = keccak256("ORGANISER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    uint256 public constant BPS = 10_000;

    enum Mode {
        Open,
        CommitReveal
    }

    enum Status {
        None,
        Active,
        Decided,
        Failed,
        Canceled
    }

    enum FailReason {
        None,
        LowTurnout,
        NoMajority,
        TieForRunoff,
        NoCandidates
    }

    struct Config {
        IHierarchyTokenStructureSnapshots electorate;
        bytes32 contextId;
        Mode mode;
        uint64 start;
        uint64 votingDuration;
        uint64 revealDuration;
        uint64 runoffDelay;
        uint16 turnoutBps;
        uint16 round1Bps;
        uint16 runoffBps;
    }

    struct Election {
        Config config;
        Status status;
        FailReason failReason;
        uint8 round;
        uint64 snapshotBlock;
        uint64 roundStart;
        uint256 eligibleWeight;
        address winner;
        string title;
    }

    uint256 public electionCount;
    mapping(uint256 electionId => Election) private _elections;
    mapping(uint256 electionId => address[]) private _candidates;
    mapping(uint256 electionId => uint256[2]) private _runoffCandidates;

    mapping(uint256 electionId => mapping(uint8 round => mapping(uint256 candidate => uint256))) public tally;
    mapping(uint256 electionId => mapping(uint8 round => uint256)) public turnoutWeight;
    mapping(uint256 electionId => mapping(uint8 round => uint256)) public castWeight;
    mapping(uint256 electionId => mapping(uint8 round => mapping(address voter => bool))) public hasParticipated;
    mapping(uint256 electionId => mapping(uint8 round => mapping(address voter => bytes32))) public commitments;
    mapping(uint256 electionId => mapping(uint8 round => mapping(address voter => uint256))) private _committedWeight;

    event ElectionCreated(
        uint256 indexed electionId,
        bytes32 indexed contextId,
        string title,
        address[] candidates,
        uint64 snapshotBlock,
        uint256 eligibleWeight
    );
    event RoundStarted(uint256 indexed electionId, uint8 round, uint64 start, uint256[] candidateIndexes);
    event Voted(uint256 indexed electionId, uint8 round, address indexed voter, uint256 candidateIndex, uint256 weight);
    event Committed(uint256 indexed electionId, uint8 round, address indexed voter, bytes32 commitment, uint256 weight);
    event Revealed(
        uint256 indexed electionId, uint8 round, address indexed voter, uint256 candidateIndex, uint256 weight
    );
    event ElectionDecided(uint256 indexed electionId, uint8 round, address indexed winner, uint256 votes);
    event ElectionFailed(uint256 indexed electionId, uint8 round, FailReason reason);
    event ElectionCanceled(uint256 indexed electionId);

    error InvalidConfig();
    error NotActive();
    error WrongPhase();
    error NotEligible();
    error AlreadyParticipated();
    error InvalidCandidate();
    error BadReveal();
    error WrongMode();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address trustedForwarder) ERC2771ContextUpgradeable(trustedForwarder) {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ORGANISER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    // ------------------------------------------------------------------ organiser

    function createElection(Config calldata config, address[] calldata candidates, string calldata title)
        external
        onlyRole(ORGANISER_ROLE)
        returns (uint256 electionId)
    {
        if (
            address(config.electorate) == address(0) || candidates.length == 0 || config.votingDuration == 0
                || config.turnoutBps > BPS || config.round1Bps > BPS || config.runoffBps > BPS
                || (config.mode == Mode.CommitReveal) != (config.revealDuration > 0) || config.start < block.timestamp
                || !DistinctAddresses.check(candidates)
        ) revert InvalidConfig();

        uint64 snapshot = uint64(block.number - 1);
        uint256 eligible = config.electorate.totalVotingWeightAt(config.contextId, snapshot);
        if (eligible == 0) revert InvalidConfig();

        electionId = ++electionCount;
        Election storage e = _elections[electionId];
        e.config = config;
        e.status = Status.Active;
        e.round = 1;
        e.snapshotBlock = snapshot;
        e.roundStart = config.start;
        e.eligibleWeight = eligible;
        e.title = title;
        _candidates[electionId] = candidates;

        emit ElectionCreated(electionId, config.contextId, title, candidates, snapshot, eligible);
        _logHistory(keccak256("election.created"), bytes32(electionId), bytes32(0), _keys1(_unitKey(config.contextId)));
        uint256[] memory all = new uint256[](candidates.length);
        for (uint256 i = 0; i < all.length; ++i) {
            all[i] = i;
        }
        emit RoundStarted(electionId, 1, config.start, all);
    }

    function cancel(uint256 electionId) external onlyRole(ORGANISER_ROLE) {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        e.status = Status.Canceled;
        emit ElectionCanceled(electionId);
    }

    // ------------------------------------------------------------------ voters

    function vote(uint256 electionId, uint256 candidateIndex) external {
        Election storage e = _elections[electionId];
        if (e.config.mode != Mode.Open) revert WrongMode();
        _requireVotingOpen(e);
        _requireValidChoice(electionId, e, candidateIndex);
        address voter = _msgSender();
        uint256 weight = _participate(electionId, e, voter);
        tally[electionId][e.round][candidateIndex] += weight;
        castWeight[electionId][e.round] += weight;
        emit Voted(electionId, e.round, voter, candidateIndex, weight);
        _logHistory(
            keccak256("election.voted"), bytes32(electionId), bytes32(uint256(e.round)), _keys1(_accountKey(voter))
        );
    }

    /// @param commitment keccak256(abi.encode(electionId, round, voter, candidateIndex, salt))
    function commit(uint256 electionId, bytes32 commitment) external {
        Election storage e = _elections[electionId];
        if (e.config.mode != Mode.CommitReveal) revert WrongMode();
        _requireVotingOpen(e);
        address voter = _msgSender();
        uint256 weight = _participate(electionId, e, voter);
        commitments[electionId][e.round][voter] = commitment;
        _committedWeight[electionId][e.round][voter] = weight;
        emit Committed(electionId, e.round, voter, commitment, weight);
        _logHistory(
            keccak256("election.committed"), bytes32(electionId), bytes32(uint256(e.round)), _keys1(_accountKey(voter))
        );
    }

    function reveal(uint256 electionId, uint256 candidateIndex, bytes32 salt) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        uint64 votingEnd = e.roundStart + e.config.votingDuration;
        if (block.timestamp <= votingEnd || block.timestamp > votingEnd + e.config.revealDuration) revert WrongPhase();
        address voter = _msgSender();
        uint8 round = e.round;
        bytes32 stored = commitments[electionId][round][voter];
        if (stored == bytes32(0) || stored != commitmentOf(electionId, round, voter, candidateIndex, salt)) {
            revert BadReveal();
        }
        _requireValidChoice(electionId, e, candidateIndex);
        delete commitments[electionId][round][voter];
        uint256 weight = _committedWeight[electionId][round][voter];
        tally[electionId][round][candidateIndex] += weight;
        castWeight[electionId][round] += weight;
        emit Revealed(electionId, round, voter, candidateIndex, weight);
    }

    // ------------------------------------------------------------------ counting

    /// @notice Anyone can close a round once voting (and revealing) has ended.
    function finalizeRound(uint256 electionId) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        uint64 closesAt = e.roundStart + e.config.votingDuration + e.config.revealDuration;
        if (block.timestamp <= closesAt) revert WrongPhase();

        uint8 round = e.round;
        if (turnoutWeight[electionId][round] * BPS <= e.eligibleWeight * e.config.turnoutBps) {
            return _fail(electionId, e, FailReason.LowTurnout);
        }

        (uint256 first, uint256 firstVotes, uint256 second, uint256 secondVotes, bool tieSecond) =
            _leaders(electionId, round);

        if (round == 1) {
            if (firstVotes * BPS > e.eligibleWeight * e.config.round1Bps) {
                return _decide(electionId, e, first, firstVotes);
            }
            if (_candidates[electionId].length < 2) return _fail(electionId, e, FailReason.NoMajority);
            if (tieSecond) return _fail(electionId, e, FailReason.TieForRunoff);
            _runoffCandidates[electionId] = [first, second];
            e.round = 2;
            // the runoff's delay counts from when round one was actually closed, so a late close cannot shorten it
            e.roundStart = uint64(block.timestamp) + e.config.runoffDelay; // closing always comes after closesAt
            uint256[] memory pair = new uint256[](2);
            pair[0] = first;
            pair[1] = second;
            emit RoundStarted(electionId, 2, e.roundStart, pair);
            return;
        }

        uint256 cast = castWeight[electionId][round];
        if (cast > 0 && firstVotes != secondVotes && firstVotes * BPS > cast * e.config.runoffBps) {
            return _decide(electionId, e, first, firstVotes);
        }
        _fail(electionId, e, FailReason.NoMajority);
    }

    // ------------------------------------------------------------------ views

    function commitmentOf(uint256 electionId, uint8 round, address voter, uint256 candidateIndex, bytes32 salt)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(electionId, round, voter, candidateIndex, salt));
    }

    function getElection(uint256 electionId) external view returns (Election memory) {
        return _elections[electionId];
    }

    function getCandidates(uint256 electionId) external view returns (address[] memory) {
        return _candidates[electionId];
    }

    function getRunoffCandidates(uint256 electionId) external view returns (uint256[2] memory) {
        return _runoffCandidates[electionId];
    }

    function weightOf(uint256 electionId, address voter) external view returns (uint256) {
        Election storage e = _elections[electionId];
        return e.config.electorate.memberVotingWeightAt(voter, e.config.contextId, e.snapshotBlock);
    }

    // ------------------------------------------------------------------ internals

    function _participate(uint256 electionId, Election storage e, address voter) internal returns (uint256 weight) {
        uint8 round = e.round;
        if (hasParticipated[electionId][round][voter]) revert AlreadyParticipated();
        weight = e.config.electorate.memberVotingWeightAt(voter, e.config.contextId, e.snapshotBlock);
        if (weight == 0) revert NotEligible();
        hasParticipated[electionId][round][voter] = true;
        turnoutWeight[electionId][round] += weight;
    }

    function _requireVotingOpen(Election storage e) internal view {
        if (e.status != Status.Active) revert NotActive();
        if (block.timestamp < e.roundStart || block.timestamp > e.roundStart + e.config.votingDuration) {
            revert WrongPhase();
        }
    }

    function _requireValidChoice(uint256 electionId, Election storage e, uint256 candidateIndex) internal view {
        if (candidateIndex >= _candidates[electionId].length) revert InvalidCandidate();
        if (e.round == 2) {
            uint256[2] storage pair = _runoffCandidates[electionId];
            if (candidateIndex != pair[0] && candidateIndex != pair[1]) revert InvalidCandidate();
        }
    }

    function _leaders(uint256 electionId, uint8 round)
        internal
        view
        returns (uint256 first, uint256 firstVotes, uint256 second, uint256 secondVotes, bool tieSecond)
    {
        uint256 n = _candidates[electionId].length;
        if (round == 2) {
            uint256[2] storage pair = _runoffCandidates[electionId];
            uint256 a = tally[electionId][2][pair[0]];
            uint256 b = tally[electionId][2][pair[1]];
            return a >= b ? (pair[0], a, pair[1], b, false) : (pair[1], b, pair[0], a, false);
        }
        // Two passes, so that the result does not depend on the order of the candidates: the leader (lowest index
        // among equals), then the best of the rest and how many of the rest share that count.
        first = type(uint256).max;
        second = type(uint256).max;
        for (uint256 i = 0; i < n; ++i) {
            uint256 v = tally[electionId][round][i];
            if (first == type(uint256).max || v > firstVotes) {
                first = i;
                firstVotes = v;
            }
        }
        uint256 sharing;
        for (uint256 i = 0; i < n; ++i) {
            if (i == first) continue;
            uint256 v = tally[electionId][round][i];
            if (second == type(uint256).max || v > secondVotes) {
                second = i;
                secondVotes = v;
                sharing = 1;
            } else if (v == secondVotes) {
                ++sharing;
            }
        }
        tieSecond = sharing > 1;
    }

    function _decide(uint256 electionId, Election storage e, uint256 candidateIndex, uint256 votes) internal {
        e.status = Status.Decided;
        e.winner = _candidates[electionId][candidateIndex];
        emit ElectionDecided(electionId, e.round, e.winner, votes);
        _logHistory(
            keccak256("election.decided"),
            bytes32(electionId),
            bytes32(uint256(uint160(e.winner))),
            _keys2(_accountKey(e.winner), _unitKey(e.config.contextId))
        );
    }

    function _fail(uint256 electionId, Election storage e, FailReason reason) internal {
        e.status = Status.Failed;
        e.failReason = reason;
        emit ElectionFailed(electionId, e.round, reason);
        _logHistory(
            keccak256("election.failed"),
            bytes32(electionId),
            bytes32(uint256(reason)),
            _keys1(_unitKey(e.config.contextId))
        );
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
