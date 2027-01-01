// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC2771Context} from "@openzeppelin/contracts/metatx/ERC2771Context.sol";
import {EncryptedElection} from "./EncryptedElection.sol";
import {CryptoSchemeRegistry} from "../crypto/CryptoSchemeRegistry.sol";
import {IAnonymousBallotVerifier} from "../crypto/IAnonymousBallotVerifier.sol";
import {Poseidon2Goldilocks} from "../libraries/Poseidon2Goldilocks.sol";

/// @title AnonymousBallots
/// @notice Encrypted elections whose ballots hide the voter and the voter's weight (spec section 19).
///
/// The organiser creates the election here. Before voting starts, each eligible voter registers a leaf, a Poseidon2
/// hash of a secret only their device knows (through the forwarder, so for free). The contract reads the voter's
/// weight from the election's snapshot, turns it into points as EncryptedElection does, and puts the leaf in the
/// Merkle tree of the voter's weight class: all voters with the same points share a class, so each class's size and
/// points are public and anyone can check them against the electorate. During voting anyone may submit a ballot
/// (usually the relayer): the ballot names no voter, only a nullifier, and its proof shows that it carries the
/// points of one class on one candidate (or none) and on the turnout slot, for a voter registered in that class, with
/// the nullifier made from the same secret. A ballot with a nullifier already used replaces the earlier one.
///
/// Key setup, decryption and the result stay in EncryptedElection; the encrypted sum is the plain sum of the latest
/// ballot per nullifier, and the last decrypted slot is the turnout, which the quorum rule uses.
contract AnonymousBallots is ERC2771Context {
    using Poseidon2Goldilocks for bytes32;

    uint256 public constant DEPTH = 16;
    uint256 public constant MAX_CLASSES = 8;
    /// Points must fit below the plaintext modulus t = 2^20 of the proven schemes, summed over all voters.
    uint256 public constant MAX_PRECISION = (1 << 20) - 1;
    uint256 public constant MAX_BALLOTS_PER_NULLIFIER = 20;

    struct Tree {
        uint32 size;
        uint32 points;
        bytes32 root;
        bytes32[16] filled;
    }

    EncryptedElection public immutable elections;
    /// @notice The Poseidon2 precompile (0xBA15 on Universitas; zero elsewhere, where the Solidity code hashes): input
    /// two digests (64 bytes), output their compression (32 bytes).
    address public immutable poseidon2;

    mapping(uint256 electionId => Tree[]) private _classes;
    mapping(uint256 electionId => mapping(uint256 points => uint256 classPlusOne)) public classOfPoints;
    mapping(uint256 electionId => mapping(address voter => bytes32 leaf)) public leafOf;
    mapping(uint256 electionId => mapping(bytes32 nullifier => bytes32 ballotHash)) public ballotHashOf;
    mapping(uint256 electionId => mapping(bytes32 nullifier => uint256)) public ballotsCastWith;
    mapping(uint256 electionId => uint256) public nullifierCount;
    mapping(uint256 electionId => bool) public fixedClasses;

    event AnonymousElectionCreated(uint256 indexed electionId, address indexed organiser);
    /// @notice A registration: with the earlier ones of the same class, enough to rebuild that class's tree.
    event VoterRegistered(
        uint256 indexed electionId, address indexed voter, uint256 indexed class, uint256 index, bytes32 leaf, uint256 points
    );
    event AnonymousBallotCast(uint256 indexed electionId, bytes32 indexed nullifier, bytes32 ballotHash, bytes ballot);
    /// @notice On a chain without the anonymous-ballot precompile the proof goes into the log; the tally checks it.
    event AnonymousBallotProof(uint256 indexed electionId, bytes32 indexed nullifier, bytes32 ballotHash, bytes proof);

    error NotOrganiser();
    error InvalidConfig();
    error NotAnonymous();
    error WrongPhase();
    error NotEligible();
    error AlreadyRegistered();
    error BadLeaf();
    error TooManyClasses();
    error ClassFull();
    error WrongScheme();
    error SchemeBroken();
    error KeyNotConfirmed();
    error PublicKeyNotStored();
    error InvalidProof();
    error TooManyBallots();
    error NoClassForPoints();

    constructor(EncryptedElection elections_, address forwarder, address poseidon2_) ERC2771Context(forwarder) {
        elections = elections_;
        poseidon2 = poseidon2_;
    }

    /// @notice Creates an anonymous election in EncryptedElection (this contract must hold its ORGANISER_ROLE and
    /// ANONYMOUS_ROLE; the caller must hold ORGANISER_ROLE there). The trustees' joint key needs one slot more than
    /// there are candidates: the last is the turnout.
    /// @param classPoints the weight classes, fixed in this order before anyone registers (1 to MAX_CLASSES distinct
    /// points values, as the electorate's snapshot gives them). A voter whose points are not among them cannot
    /// register, so the organiser sees a missing class before voting rather than a voter finding it. Empty: classes
    /// open in registration order as voters arrive, at most MAX_CLASSES of them (test setups only).
    function createAnonymousElection(
        EncryptedElection.Config calldata config,
        address[] calldata candidates,
        address[] calldata trustees,
        string calldata title,
        string calldata publicKeyURI,
        uint32[] calldata classPoints
    ) external returns (uint256 electionId) {
        if (!elections.hasRole(elections.ORGANISER_ROLE(), _msgSender())) revert NotOrganiser();
        if (config.precision > MAX_PRECISION || classPoints.length > MAX_CLASSES) revert InvalidConfig();
        electionId = elections.createElection(config, candidates, trustees, title, publicKeyURI);
        elections.addAnonymousPoints(electionId, 0, 0);
        Tree[] storage classes = _classes[electionId];
        for (uint256 i = 0; i < classPoints.length; ++i) {
            uint256 points = classPoints[i];
            if (points == 0 || points > config.precision || classOfPoints[electionId][points] != 0) revert InvalidConfig();
            classes.push();
            classes[i].points = uint32(points);
            classes[i].root = Poseidon2Goldilocks.zero(DEPTH);
            classOfPoints[electionId][points] = i + 1;
        }
        fixedClasses[electionId] = classPoints.length != 0;
        emit AnonymousElectionCreated(electionId, _msgSender());
    }

    /// @notice Registers the caller's leaf before voting starts. One leaf per eligible voter; it cannot be changed.
    function register(uint256 electionId, bytes32 leaf) external {
        if (elections.anonymousRegistryOf(electionId) != address(this)) revert NotAnonymous();
        EncryptedElection.Election memory e = elections.getElection(electionId);
        if (e.status != EncryptedElection.Status.Active || block.timestamp >= e.config.start) revert WrongPhase();
        if (leaf == bytes32(0) || !Poseidon2Goldilocks.isCanonical(leaf)) revert BadLeaf();
        address voter = _msgSender();
        if (leafOf[electionId][voter] != bytes32(0)) revert AlreadyRegistered();
        uint256 weight = e.config.electorate.memberVotingWeightAt(voter, e.config.contextId, e.snapshotBlock);
        uint256 points = (weight * e.config.precision) / e.eligibleWeight;
        if (points == 0) revert NotEligible();

        uint256 c = classOfPoints[electionId][points];
        Tree[] storage classes = _classes[electionId];
        if (c == 0) {
            if (fixedClasses[electionId]) revert NoClassForPoints();
            if (classes.length == MAX_CLASSES) revert TooManyClasses();
            classes.push();
            c = classes.length;
            classOfPoints[electionId][points] = c;
            classes[c - 1].points = uint32(points);
        }
        Tree storage t = classes[c - 1];
        uint256 index = t.size;
        if (index == 1 << DEPTH) revert ClassFull();
        t.root = _insert(t, leaf, index);
        t.size = uint32(index + 1);
        leafOf[electionId][voter] = leaf;
        elections.addAnonymousPoints(electionId, points, weight);
        emit VoterRegistered(electionId, voter, c - 1, index, leaf, points);
    }

    /// @notice Submits an anonymous ballot during voting. Anyone may submit it: the proof, not the sender, shows that
    /// a registered voter made it.
    function castAnonymousBallot(uint256 electionId, bytes calldata ballot, bytes32 nullifier, bytes calldata proof)
        external
    {
        EncryptedElection el = elections;
        if (el.anonymousRegistryOf(electionId) != address(this)) revert NotAnonymous();
        EncryptedElection.Election memory e = el.getElection(electionId);
        if (e.status != EncryptedElection.Status.Active) revert WrongPhase();
        if (block.timestamp < e.config.start || block.timestamp > e.config.start + e.config.votingDuration) {
            revert WrongPhase();
        }
        CryptoSchemeRegistry schemes = el.schemes();
        if (schemes.statusOf(e.config.schemeId) == CryptoSchemeRegistry.Status.Broken) revert SchemeBroken();
        if (el.ballotSchemeId(ballot) != e.config.schemeId) revert WrongScheme();
        if (el.keyConfirmations(electionId) != el.trusteesOf(electionId).length) revert KeyNotConfirmed();
        if (!Poseidon2Goldilocks.isCanonical(nullifier)) revert InvalidProof();
        uint256 seq = ballotsCastWith[electionId][nullifier];
        if (seq >= MAX_BALLOTS_PER_NULLIFIER) revert TooManyBallots();
        ballotsCastWith[electionId][nullifier] = seq + 1;

        bytes32 h = keccak256(ballot);
        address verifier = el.verifierOf(electionId);
        if (verifier != address(0)) {
            if (!el.publicKeyStored(electionId)) revert PublicKeyNotStored();
            if (!IAnonymousBallotVerifier(verifier).verifyAnonymousBallot(
                    electionId,
                    nullifier,
                    el.publicKeyChunksOf(electionId),
                    _ballotStatement(electionId, seq),
                    el.ballotCiphertext(ballot),
                    proof
                )) {
                revert InvalidProof();
            }
        } else if (proof.length != 0) {
            emit AnonymousBallotProof(electionId, nullifier, h, proof);
        }
        if (ballotHashOf[electionId][nullifier] == bytes32(0)) nullifierCount[electionId] += 1;
        ballotHashOf[electionId][nullifier] = h;
        emit AnonymousBallotCast(electionId, nullifier, h, ballot);
    }

    // ------------------------------------------------------------------ views

    /// @notice The classes as the proof takes them: their number, each root, then each class's points (uint32 BE).
    function statementOf(uint256 electionId) public view returns (bytes memory s) {
        Tree[] storage classes = _classes[electionId];
        uint256 g = classes.length;
        s = new bytes(1 + 36 * g);
        s[0] = bytes1(uint8(g));
        for (uint256 i = 0; i < g; ++i) {
            bytes32 root = classes[i].root;
            bytes4 points = bytes4(classes[i].points);
            assembly ("memory-safe") {
                mstore(add(add(s, 33), mul(i, 32)), root)
            }
            for (uint256 b = 0; b < 4; ++b) {
                s[1 + 32 * g + 4 * i + b] = points[b];
            }
        }
    }

    /// @notice The statement a ballot for `nullifier` is proved against now: the classes, the number of candidates and
    /// how many ballots the chain already holds for that nullifier (so an older ballot cannot be replayed over a
    /// newer one: its proof names an earlier count).
    function ballotStatementOf(uint256 electionId, bytes32 nullifier) external view returns (bytes memory) {
        return _ballotStatement(electionId, ballotsCastWith[electionId][nullifier]);
    }

    function _ballotStatement(uint256 electionId, uint256 seq) internal view returns (bytes memory) {
        return abi.encodePacked(statementOf(electionId), uint8(elections.candidatesOf(electionId).length), uint32(seq));
    }

    function classCount(uint256 electionId) external view returns (uint256) {
        return _classes[electionId].length;
    }

    /// @return root the class tree's root
    /// @return size registered voters in the class
    /// @return points each one's points
    function classOf(uint256 electionId, uint256 class) external view returns (bytes32 root, uint256 size, uint256 points) {
        Tree storage t = _classes[electionId][class];
        return (t.root, t.size, t.points);
    }

    /// @notice zeros(d) is the root of an empty subtree of height d (zeros(0) is the empty leaf).
    function zeros(uint256 d) public pure returns (bytes32) {
        return Poseidon2Goldilocks.zero(d);
    }

    // ------------------------------------------------------------------ the tree

    function _compress(bytes32 left, bytes32 right) private view returns (bytes32) {
        if (poseidon2 != address(0)) {
            (bool ok, bytes memory out) = poseidon2.staticcall(abi.encodePacked(left, right));
            if (ok && out.length == 32) return bytes32(out);
        }
        return Poseidon2Goldilocks.compress(left, right);
    }

    function _insert(Tree storage t, bytes32 leaf, uint256 index) private returns (bytes32 cur) {
        cur = leaf;
        for (uint256 d = 0; d < DEPTH; ++d) {
            if ((index >> d) & 1 == 0) {
                t.filled[d] = cur;
                cur = _compress(cur, Poseidon2Goldilocks.zero(d));
            } else {
                cur = _compress(t.filled[d], cur);
            }
        }
    }
}
