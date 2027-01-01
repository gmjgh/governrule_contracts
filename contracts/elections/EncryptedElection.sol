// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {DistinctAddresses} from "../libraries/DistinctAddresses.sol";
import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";
import {ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ContextUpgradeable.sol";
import {ERC2771ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/metatx/ERC2771ContextUpgradeable.sol";
import {IHierarchyTokenStructureSnapshots} from "../interfaces/IHierarchyTokenStructureSnapshots.sol";
import {CryptoSchemeRegistry} from "../crypto/CryptoSchemeRegistry.sol";
import {BlobStore} from "../crypto/BlobStore.sol";
import {IBallotVerifier} from "../crypto/IBallotVerifier.sol";
import {IPartialVerifier} from "../crypto/IPartialVerifier.sol";

/// @title EncryptedElection
/// @notice Secret-ballot elections with post-quantum encrypted ballots (prototype of docs/encrypted-ballot-spec.md).
///
/// Flow: trustees run key generation off chain and the organiser creates the election with the joint public key's
/// hash and a scheme from CryptoSchemeRegistry. Voters cast encrypted one-hot ballots (through the forwarder, so
/// for free) and may re-vote; only the last ballot counts. The ballots are in the event log, so anyone can compute
/// the encrypted weighted sum. After voting closes every trustee publishes a partial decryption, then submits the
/// totals; when all agree, the result is final.
///
/// When the scheme's verifier also checks partial decryptions (IPartialVerifier), the organiser registers the hash
/// of every key share's public half before the trustees confirm the key, and only partial decryptions proven against
/// those key shares are accepted. Without such a verifier (a chain without the precompiles) a proven partial carries
/// its proof in the `PartialDecryptionProof` event, and the tally software checks it.
///
/// Ballots cast here carry the voter's address and public weight. In an anonymous election (AnonymousBallots, spec
/// section 19) ballots are cast there instead, hide the voter and the weight, and carry one more slot: the turnout.
contract EncryptedElection is GovernedUpgradeable, ERC2771ContextUpgradeable, HistoryWriter {
    bytes32 public constant ORGANISER_ROLE = keccak256("ORGANISER_ROLE");
    /// @notice Held by TrusteeComplaints, which ends an election's setup after a complaint about a dealer.
    bytes32 public constant COMPLAINTS_ROLE = keccak256("COMPLAINTS_ROLE");
    /// @notice Held by AnonymousBallots, which marks its elections and adds each registered voter's points.
    bytes32 public constant ANONYMOUS_ROLE = keccak256("ANONYMOUS_ROLE");
    uint256 public constant BPS = 10_000;

    enum Status {
        None,
        Active,
        Decided,
        Failed,
        Canceled,
        Disputed
    }

    enum FailReason {
        None,
        LowTurnout,
        Tie,
        DecryptionTimeout,
        NoVotes,
        BadDealer, // a dealer sent a wrong key share (TrusteeComplaints)
        FalseComplaint, // a trustee complained about a dealing that was right
        DealingDisputed // a complaint the chain could not judge; anyone judges its evidence off chain
    }

    struct Config {
        IHierarchyTokenStructureSnapshots electorate;
        bytes32 contextId;
        bytes32 schemeId;
        bytes32 publicKeyHash;
        uint64 start;
        uint64 votingDuration;
        uint64 decryptionDuration;
        uint16 turnoutBps;
        uint32 precision;
        /// k of the m trustees decrypt (0 means all of them). The trustees share their keys by replicated additive
        /// sharing (see @universitas/pqballot threshold.ts): one partial decryption per set of m - k + 1 trustees.
        uint8 threshold;
    }

    struct Election {
        Config config;
        Status status;
        FailReason failReason;
        uint64 snapshotBlock;
        uint256 eligibleWeight;
        uint256 castWeight;
        uint256 castPoints;
        uint32 partialsPublished;
        uint32 resultsSubmitted;
        bytes32 resultHash;
        address winner;
        string title;
        string publicKeyURI;
    }

    CryptoSchemeRegistry public schemes;
    uint256 public electionCount;
    mapping(uint256 electionId => Election) private _elections;
    mapping(uint256 electionId => address[]) private _candidates;
    mapping(uint256 electionId => address[]) private _trustees;
    mapping(uint256 electionId => mapping(address => bool)) public isTrustee;
    mapping(uint256 electionId => address[]) private _voters;
    mapping(uint256 electionId => mapping(address voter => bytes32)) public ballotHashOf;
    mapping(uint256 electionId => mapping(address voter => uint256)) public pointsOf;
    mapping(uint256 electionId => mapping(address trustee => bytes32)) public partialHashOf;
    mapping(uint256 electionId => mapping(address trustee => bytes32)) public submittedResultOf;
    mapping(uint256 electionId => uint256[]) private _totals;
    /// The scheme's verifier when the election was created: replacing a scheme's verifier later does not change
    /// the rules of a running election.
    mapping(uint256 electionId => address) public verifierOf;
    /// The public key as BlobStore chunks, needed on chain only when the election has a verifier.
    mapping(uint256 electionId => address[]) private _publicKeyChunks;
    mapping(uint256 electionId => bool) public publicKeyStored;
    mapping(uint256 electionId => mapping(address voter => uint256)) public ballotsCastBy;
    /// Each trustee confirms that the election's key hash is the hash of the joint key built from the trustees'
    /// public shares, so the organiser alone cannot substitute a key whose secret it knows. Voting needs all of them.
    mapping(uint256 electionId => mapping(address trustee => bool)) public keyConfirmedBy;
    mapping(uint256 electionId => uint256) public keyConfirmations;
    /// Before anyone decrypts, every trustee commits to the hash of the encrypted sum it computed itself from the
    /// ballots in the log. Partial decryptions are accepted only once all commitments agree, so a trustee handed
    /// something other than the sum (one voter's ballot, say) cannot be made to decrypt it.
    mapping(uint256 electionId => mapping(address trustee => bytes32)) public sumHashOf;
    mapping(uint256 electionId => bytes32) public agreedSumHash;
    mapping(uint256 electionId => uint256) public sumCommitments;
    /// k for each election (m when its config said 0), and the number of trustee sets C(m, k - 1).
    mapping(uint256 electionId => uint256) public thresholdOf;
    mapping(uint256 electionId => uint256) public setCountOf;
    mapping(uint256 electionId => mapping(address trustee => uint256)) public trusteeIndexPlusOne;
    mapping(uint256 electionId => mapping(uint256 setMask => bytes32)) public setPartialHashOf;
    /// keccak256 of the public half of each key share: by trustee index when every trustee decrypts, by set mask for
    /// k-of-m trustees. Registered once by the organiser, before any trustee confirms the key.
    mapping(uint256 electionId => mapping(uint256 keyId => bytes32)) public keyShareHashOf;
    mapping(uint256 electionId => bool) public keySharesRegistered;
    /// True when the election's verifier checks partial decryptions: only proven ones are then accepted.
    mapping(uint256 electionId => bool) public partialProofsRequired;
    /// The private channel for key shares (channel.ts in the pqballot package): each trustee's ML-KEM-768 encapsulation
    /// key for this election (hash), and each sealed bundle a dealer posted to a recipient (hash).
    mapping(uint256 electionId => mapping(address trustee => bytes32)) public channelKeyHashOf;
    mapping(uint256 electionId => mapping(address dealer => mapping(uint256 recipient => bytes32))) public keyBundleHashOf;
    /// @notice The trustee a complaint found at fault (zero when the chain could not judge it).
    mapping(uint256 electionId => address) public faultyTrusteeOf;
    /// @notice The AnonymousBallots contract of an anonymous election (zero for a public-weight one).
    mapping(uint256 electionId => address) public anonymousRegistryOf;
    /// @notice An anonymous election whose totals stay secret: only its proven outcome is public (spec section 20).
    mapping(uint256 electionId => bool) public hiddenResultOf;

    /// A voter may change their ballot, but not without limit: each ballot is tens of kilobytes paid by a relayer.
    uint256 public constant MAX_BALLOTS_PER_VOTER = 8;
    /// Points must stay below the plaintext modulus t = 2^20 of the ballot schemes: a total of exactly t would wrap
    /// to 0 when decrypted.
    uint32 public constant MAX_PRECISION = (1 << 20) - 1;
    /// A public key of up to 64 candidates at n = 4096 is about 2 MiB, 86 chunks of BlobStore.MAX_CHUNK.
    uint256 public constant MAX_KEY_CHUNKS = 96;
    /// Trustee sets are bit masks over the trustee list.
    uint256 public constant MAX_TRUSTEES = 16;
    /// Each set adds a partial decryption: C(m, k - 1) of them. A proof bounds each partial's flooding noise below 2^40,
    /// but whoever publishes s partials can move each total by up to s * 2^40, and k - 1 trustees can publish all
    /// sets but one. With at most 6 partials every total's noise stays below 6 * 2^40 plus the ballots' own, short of
    /// half a point (2^43 - 2^12), whoever publishes them, so no group of trustees can move or block a result
    /// (spec, section 20.5). So: up to 6 trustees all decrypting, or 2 of up to 6, or 3 of 4.
    uint256 public constant MAX_SETS = 6;
    /// ML-KEM-768 encapsulation keys are 1184 bytes; a sealed bundle holds at most 6 key shares.
    uint256 public constant CHANNEL_KEY_BYTES = 1184;
    uint256 public constant MAX_BUNDLE_BYTES = 1 << 20;

    event ElectionCreated(
        uint256 indexed electionId,
        bytes32 indexed contextId,
        bytes32 indexed schemeId,
        string title,
        address[] candidates,
        address[] trustees,
        bytes32 publicKeyHash,
        string publicKeyURI,
        uint64 snapshotBlock,
        uint256 eligibleWeight
    );
    /// @dev The joint public key goes on chain once, so voters need nothing but a node to encrypt.
    event PublicKeyPublished(uint256 indexed electionId, bytes publicKey);
    /// @dev The ballot itself is only in this event: anyone recomputes the encrypted sum from the log.
    event BallotCast(
        uint256 indexed electionId, address indexed voter, uint256 points, bytes32 ballotHash, bytes ballot
    );
    event PartialDecryptionPublished(
        uint256 indexed electionId, address indexed trustee, bytes32 partialHash, bytes share
    );
    event ResultSubmitted(uint256 indexed electionId, address indexed trustee, bytes32 resultHash);
    event ElectionDecided(uint256 indexed electionId, address indexed winner, uint256[] totals);
    event ElectionFailed(uint256 indexed electionId, FailReason reason, uint256[] totals);
    event ElectionDisputed(uint256 indexed electionId);
    event ElectionCanceled(uint256 indexed electionId, bytes32 reasonHash);
    event PublicKeyStored(uint256 indexed electionId, uint256 chunks);
    /// @dev Emitted for elections without an on-chain verifier, so that trustees and auditors can check every proof
    /// before counting a ballot.
    event BallotProof(uint256 indexed electionId, address indexed voter, bytes32 ballotHash, bytes proof);
    event PublicKeyConfirmed(uint256 indexed electionId, address indexed trustee);
    event EncryptedSumCommitted(uint256 indexed electionId, address indexed trustee, bytes32 sumHash);
    event ChannelKeyRegistered(uint256 indexed electionId, address indexed trustee, bytes encapsulationKey);
    /// @dev The sealed bundle is only in this event; the recipient reads it from the log and knows the dealer by
    /// the account that posted it.
    event KeyBundlePosted(uint256 indexed electionId, address indexed dealer, uint256 indexed recipient, bytes sealedBundle);
    event KeySharesRegistered(uint256 indexed electionId, uint256[] keyIds, bytes32[] hashes);
    /// @dev The key share's public half travels with the proof, so the tally can check it against the registered hash.
    event PartialDecryptionProof(
        uint256 indexed electionId, address indexed trustee, uint256 setMask, bytes32 shareHash, bytes keyShare, bytes proof
    );
    event SetPartialDecryptionPublished(
        uint256 indexed electionId, address indexed trustee, uint256 indexed setMask, bytes32 partialHash, bytes share
    );

    error InvalidConfig();
    error SchemeNotUsable(bytes32 schemeId);
    error SchemeBroken(bytes32 schemeId);
    error WrongScheme();
    error NotActive();
    error WrongPhase();
    error NotEligible();
    error NotTrustee();
    error AlreadyPublished();
    error InvalidProof();
    error PublicKeyNotStored();
    error PublicKeyAlreadyStored();
    error NotOrganiserOrTrustee();
    error CancelTooLate();
    error TooManyBallots();
    error TooManyKeyChunks();
    error InvalidTotals();
    error WrongPublicKey();
    error KeyNotConfirmed();
    error SumNotAgreed();
    error NotInSet();
    error ProofRequired();
    error KeySharesMissing();
    error WrongKeyShare();
    error WrongSum();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address trustedForwarder) ERC2771ContextUpgradeable(trustedForwarder) {}

    function initialize(address admin, CryptoSchemeRegistry registry) external initializer {
        __Governed_init(admin);
        _grantRole(ORGANISER_ROLE, admin);
        schemes = registry;
    }

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    // ------------------------------------------------------------------ setup

    function createElection(
        Config calldata config,
        address[] calldata candidates,
        address[] calldata trustees,
        string calldata title,
        string calldata publicKeyURI
    ) external onlyRole(ORGANISER_ROLE) returns (uint256 electionId) {
        if (
            address(config.electorate) == address(0) || candidates.length < 2 || trustees.length == 0
                || trustees.length > MAX_TRUSTEES || config.threshold > trustees.length
                || !DistinctAddresses.check(candidates)
                || config.votingDuration == 0 || config.decryptionDuration == 0 || config.turnoutBps > BPS
                || config.precision == 0 || config.precision > MAX_PRECISION || config.publicKeyHash == bytes32(0)
                || config.start < block.timestamp
        ) revert InvalidConfig();
        if (!schemes.isUsableForNewElections(config.schemeId)) revert SchemeNotUsable(config.schemeId);

        uint64 snapshot = uint64(block.number - 1);
        uint256 eligible = config.electorate.totalVotingWeightAt(config.contextId, snapshot);
        if (eligible == 0) revert InvalidConfig();

        electionId = ++electionCount;
        Election storage e = _elections[electionId];
        e.config = config;
        e.status = Status.Active;
        e.snapshotBlock = snapshot;
        e.eligibleWeight = eligible;
        e.title = title;
        e.publicKeyURI = publicKeyURI;
        _candidates[electionId] = candidates;
        for (uint256 i = 0; i < trustees.length; ++i) {
            if (trustees[i] == address(0) || isTrustee[electionId][trustees[i]]) revert InvalidConfig();
            isTrustee[electionId][trustees[i]] = true;
            trusteeIndexPlusOne[electionId][trustees[i]] = i + 1;
        }
        _trustees[electionId] = trustees;
        uint256 k = config.threshold == 0 ? trustees.length : config.threshold;
        uint256 sets = _binomial(trustees.length, k - 1);
        if (sets > MAX_SETS) revert InvalidConfig();
        thresholdOf[electionId] = k;
        setCountOf[electionId] = sets;
        address verifier = schemes.scheme(config.schemeId).verifier;
        verifierOf[electionId] = verifier;
        if (verifier != address(0)) {
            (bool ok, bytes memory out) =
                verifier.staticcall(abi.encodeCall(IPartialVerifier.supportsPartialProofs, ()));
            partialProofsRequired[electionId] = ok && out.length == 32 && abi.decode(out, (bool));
        }
        emit ElectionCreated(
            electionId,
            config.contextId,
            config.schemeId,
            title,
            candidates,
            trustees,
            config.publicKeyHash,
            publicKeyURI,
            snapshot,
            eligible
        );
        _logHistory(
            keccak256("election.created"), bytes32(electionId), config.schemeId, _keys1(_unitKey(config.contextId))
        );
    }

    /// @notice Puts the joint public key in the log. Anyone may call it; the key must match the hash fixed at creation.
    function publishPublicKey(uint256 electionId, bytes calldata publicKey) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (keccak256(publicKey) != e.config.publicKeyHash) revert WrongPublicKey();
        emit PublicKeyPublished(electionId, publicKey);
    }

    /// @notice Stores the public key on chain in chunks, for elections whose verifier needs it. Organisers or
    /// trustees upload the chunks in order, then `sealPublicKey` checks them against the hash fixed at creation.
    /// @notice A trustee confirms the key hash fixed at creation, after checking that it is the hash of the joint
    /// key combined from every trustee's public share. Ballots are accepted only once all trustees have confirmed.
    function confirmPublicKey(uint256 electionId, bytes32 publicKeyHash) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (partialProofsRequired[electionId] && !keySharesRegistered[electionId]) revert KeySharesMissing();
        address trustee = _msgSender();
        if (!isTrustee[electionId][trustee]) revert NotTrustee();
        if (publicKeyHash != e.config.publicKeyHash) revert WrongPublicKey();
        if (keyConfirmedBy[electionId][trustee]) revert AlreadyPublished();
        keyConfirmedBy[electionId][trustee] = true;
        keyConfirmations[electionId] += 1;
        emit PublicKeyConfirmed(electionId, trustee);
    }

    /// @notice A trustee's ML-KEM-768 encapsulation key for this election, to which the other trustees seal the key
    /// shares they deal it. Once per trustee, before any key is confirmed.
    function registerChannelKey(uint256 electionId, bytes calldata encapsulationKey) external {
        address trustee = _msgSender();
        _requireSetup(electionId, trustee);
        if (encapsulationKey.length != CHANNEL_KEY_BYTES) revert InvalidConfig();
        if (channelKeyHashOf[electionId][trustee] != bytes32(0)) revert AlreadyPublished();
        channelKeyHashOf[electionId][trustee] = keccak256(encapsulationKey);
        emit ChannelKeyRegistered(electionId, trustee, encapsulationKey);
    }

    /// @notice A dealer posts a sealed bundle of key shares for the trustee at `recipient` (its index), once per
    /// recipient, before any key is confirmed. The recipient must have registered a channel key.
    function postKeyBundle(uint256 electionId, uint256 recipient, bytes calldata sealedBundle) external {
        address dealer = _msgSender();
        _requireSetup(electionId, dealer);
        address[] storage t = _trustees[electionId];
        if (recipient >= t.length || t[recipient] == dealer) revert InvalidConfig();
        if (channelKeyHashOf[electionId][t[recipient]] == bytes32(0)) revert KeySharesMissing();
        if (sealedBundle.length == 0 || sealedBundle.length > MAX_BUNDLE_BYTES) revert InvalidConfig();
        if (keyBundleHashOf[electionId][dealer][recipient] != bytes32(0)) revert AlreadyPublished();
        keyBundleHashOf[electionId][dealer][recipient] = keccak256(sealedBundle);
        emit KeyBundlePosted(electionId, dealer, recipient, sealedBundle);
    }

    function _requireSetup(uint256 electionId, address trustee) internal view {
        if (_elections[electionId].status != Status.Active) revert NotActive();
        if (!isTrustee[electionId][trustee]) revert NotTrustee();
        if (keyConfirmations[electionId] != 0) revert WrongPhase();
    }

    /// @notice Registers the hash of every key share's public half, once, before any trustee confirms the key: for
    /// each trustee index (0 .. m - 1) when every trustee decrypts, for each set mask with k-of-m trustees. Trustees
    /// check, before they confirm, that the joint key is the sum of exactly these shares.
    function registerKeyShares(uint256 electionId, uint256[] calldata keyIds, bytes32[] calldata hashes)
        external
        onlyRole(ORGANISER_ROLE)
    {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (keySharesRegistered[electionId] || keyConfirmations[electionId] != 0) revert AlreadyPublished();
        uint256 m = _trustees[electionId].length;
        uint256 k = thresholdOf[electionId];
        if (keyIds.length != hashes.length || keyIds.length != setCountOf[electionId]) revert InvalidConfig();
        for (uint256 i = 0; i < keyIds.length; ++i) {
            uint256 id = keyIds[i];
            bool valid = k == m ? id < m : (id >> m == 0 && _popcount(id) == m - k + 1);
            if (!valid || hashes[i] == bytes32(0) || keyShareHashOf[electionId][id] != bytes32(0)) {
                revert InvalidConfig();
            }
            keyShareHashOf[electionId][id] = hashes[i];
        }
        keySharesRegistered[electionId] = true;
        emit KeySharesRegistered(electionId, keyIds, hashes);
    }

    function storePublicKeyChunk(uint256 electionId, uint256 index, bytes calldata chunk) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        address sender = _msgSender();
        if (!hasRole(ORGANISER_ROLE, sender) && !isTrustee[electionId][sender]) revert NotOrganiserOrTrustee();
        if (publicKeyStored[electionId]) revert PublicKeyAlreadyStored();
        address[] storage chunks = _publicKeyChunks[electionId];
        if (index == 0) delete _publicKeyChunks[electionId]; // index 0 restarts an upload that went wrong
        else if (index != chunks.length) revert InvalidConfig();
        if (index >= MAX_KEY_CHUNKS) revert TooManyKeyChunks();
        if (chunk.length == 0) revert InvalidConfig(); // the precompile refuses empty chunks
        chunks.push(BlobStore.write(chunk));
    }

    function sealPublicKey(uint256 electionId) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (publicKeyStored[electionId]) revert PublicKeyAlreadyStored();
        if (keccak256(publicKeyOf(electionId)) != e.config.publicKeyHash) revert WrongPublicKey();
        publicKeyStored[electionId] = true;
        emit PublicKeyStored(electionId, _publicKeyChunks[electionId].length);
    }

    /// @notice The public key stored on chain (empty if it was not stored).
    function publicKeyOf(uint256 electionId) public view returns (bytes memory key) {
        address[] storage chunks = _publicKeyChunks[electionId];
        uint256 total;
        for (uint256 i = 0; i < chunks.length; ++i) {
            total += chunks[i].code.length - 1;
        }
        key = new bytes(total); // one allocation, filled in place: no quadratic copying
        uint256 off;
        for (uint256 i = 0; i < chunks.length; ++i) {
            address c = chunks[i];
            uint256 len = c.code.length - 1;
            assembly ("memory-safe") {
                extcodecopy(c, add(add(key, 0x20), off), 1, len)
            }
            off += len;
        }
    }

    /// @notice The BlobStore contracts that hold the stored public key, in order.
    function publicKeyChunksOf(uint256 electionId) external view returns (address[] memory) {
        return _publicKeyChunks[electionId];
    }

    /// @notice Stop an election, for example because its scheme was found broken. Re-run it with a new scheme.
    /// Once voting has closed the partial decryptions may already show the result, so an election can then only be
    /// stopped if its scheme was marked broken.
    function cancel(uint256 electionId, bytes32 reasonHash) external onlyRole(ORGANISER_ROLE) {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (
            block.timestamp > e.config.start + e.config.votingDuration
                && schemes.statusOf(e.config.schemeId) != CryptoSchemeRegistry.Status.Broken
        ) revert CancelTooLate();
        e.status = Status.Canceled;
        emit ElectionCanceled(electionId, reasonHash);
    }

    // ------------------------------------------------------------------ voting

    /// @param ballot the envelope from @universitas/pqballot: it names the scheme, which must be the election's
    /// @param proof validity proof for the scheme's verifier; empty while the scheme has none
    function castBallot(uint256 electionId, bytes calldata ballot, bytes calldata proof) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (anonymousRegistryOf[electionId] != address(0)) revert WrongScheme();
        if (block.timestamp < e.config.start || block.timestamp > e.config.start + e.config.votingDuration) {
            revert WrongPhase();
        }
        bytes32 schemeId = e.config.schemeId;
        if (schemes.statusOf(schemeId) == CryptoSchemeRegistry.Status.Broken) revert SchemeBroken(schemeId);
        if (ballotSchemeId(ballot) != schemeId) revert WrongScheme();
        if (keyConfirmations[electionId] != _trustees[electionId].length) revert KeyNotConfirmed();

        address voter = _msgSender();
        // cheap checks first: an ineligible caller must not make the chain verify a proof
        bool first = ballotHashOf[electionId][voter] == bytes32(0);
        uint256 weight;
        if (first) {
            weight = e.config.electorate.memberVotingWeightAt(voter, e.config.contextId, e.snapshotBlock);
            if (weight == 0) revert NotEligible();
        }
        if (++ballotsCastBy[electionId][voter] > MAX_BALLOTS_PER_VOTER) revert TooManyBallots();
        bytes32 h = keccak256(ballot);
        address verifier = verifierOf[electionId];
        if (verifier != address(0)) {
            if (!publicKeyStored[electionId]) revert PublicKeyNotStored();
            if (!IBallotVerifier(verifier).verifyBallot(
                    electionId, voter, _publicKeyChunks[electionId], ballotCiphertext(ballot), proof
                )) {
                revert InvalidProof();
            }
        } else if (proof.length != 0) {
            emit BallotProof(electionId, voter, h, proof);
        }

        uint256 points;
        if (first) {
            points = (weight * e.config.precision) / e.eligibleWeight;
            pointsOf[electionId][voter] = points;
            e.castWeight += weight;
            e.castPoints += points;
            _voters[electionId].push(voter);
        } else {
            points = pointsOf[electionId][voter]; // a re-vote replaces the earlier ballot
        }
        ballotHashOf[electionId][voter] = h;
        emit BallotCast(electionId, voter, points, h, ballot);
        _logHistory(keccak256("election.voted"), bytes32(electionId), h, _keys1(_accountKey(voter)));
    }

    /// @notice AnonymousBallots marks its election before voting starts (points 0) and then adds each registered
    /// voter's points and weight: in an anonymous election castPoints and castWeight count registered voters, and the
    /// turnout is decrypted from the ballots' last slot.
    function addAnonymousPoints(uint256 electionId, uint256 points, uint256 weight) external onlyRole(ANONYMOUS_ROLE) {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active || block.timestamp >= e.config.start) revert WrongPhase();
        address registry = anonymousRegistryOf[electionId];
        if (registry == address(0)) anonymousRegistryOf[electionId] = msg.sender;
        else if (registry != msg.sender) revert WrongScheme();
        // weight type(uint256).max marks a hidden-result election
        if (weight == type(uint256).max) {
            hiddenResultOf[electionId] = true;
            return;
        }
        e.castPoints += points;
        e.castWeight += weight;
    }

    // ------------------------------------------------------------------ counting

    /// @notice A trustee commits to keccak256 of the encrypted sum it computed from the ballots in the log. If two
    /// trustees disagree, the election is disputed and nobody decrypts.
    function commitEncryptedSum(uint256 electionId, bytes32 sumHash) external {
        Election storage e = _elections[electionId];
        _requireDecryptionPhase(e);
        address trustee = _msgSender();
        if (!isTrustee[electionId][trustee]) revert NotTrustee();
        if (sumHash == bytes32(0)) revert InvalidConfig();
        if (sumHashOf[electionId][trustee] != bytes32(0)) revert AlreadyPublished();
        sumHashOf[electionId][trustee] = sumHash;
        emit EncryptedSumCommitted(electionId, trustee, sumHash);
        if (sumCommitments[electionId] == 0) {
            agreedSumHash[electionId] = sumHash;
        } else if (agreedSumHash[electionId] != sumHash) {
            e.status = Status.Disputed;
            emit ElectionDisputed(electionId);
            return;
        }
        sumCommitments[electionId] += 1;
    }

    /// @notice A trustee's partial decryption of the agreed encrypted sum (see `commitEncryptedSum`).
    function publishPartialDecryption(uint256 electionId, bytes calldata share) external {
        if (partialProofsRequired[electionId]) revert ProofRequired();
        _recordPartial(electionId, _msgSender(), 0, share);
    }

    /// @notice A trustee's partial decryption of the agreed sum for one set of m - k + 1 trustees it belongs to
    /// (bit i of `setMask` = trustee i). Each set is published once, by any of its members.
    function publishSetPartialDecryption(uint256 electionId, uint256 setMask, bytes calldata share) external {
        if (partialProofsRequired[electionId]) revert ProofRequired();
        _recordPartial(electionId, _msgSender(), setMask, share);
    }

    /// @notice A partial decryption with its proof of correctness (setMask 0 when every trustee decrypts). The key
    /// share must be the one registered for this trustee or set, and the sum the one the trustees agreed on. With an
    /// on-chain verifier the proof is checked here; otherwise it goes into `PartialDecryptionProof` for the tally.
    function publishProvenPartialDecryption(
        uint256 electionId,
        uint256 setMask,
        bytes calldata share,
        bytes calldata keyShare,
        bytes calldata encryptedSum,
        bytes calldata proof
    ) external {
        address trustee = _msgSender();
        uint256 index = trusteeIndexPlusOne[electionId][trustee];
        if (index == 0) revert NotTrustee();
        if (!keySharesRegistered[electionId]) revert KeySharesMissing();
        uint256 keyId = thresholdOf[electionId] == _trustees[electionId].length ? index - 1 : setMask;
        if (keccak256(keyShare) != keyShareHashOf[electionId][keyId]) revert WrongKeyShare();
        if (keccak256(encryptedSum) != agreedSumHash[electionId]) revert WrongSum();
        _recordPartial(electionId, trustee, setMask, share); // the phase, set and duplicate checks come first
        if (partialProofsRequired[electionId]) {
            if (setMask > type(uint32).max) revert NotInSet();
            if (!IPartialVerifier(verifierOf[electionId]).verifyPartial(
                    electionId, trustee, uint32(setMask), keyShare, encryptedSum, share, proof
                )) revert InvalidProof();
        } else {
            emit PartialDecryptionProof(electionId, trustee, setMask, keccak256(share), keyShare, proof);
        }
    }

    function _recordPartial(uint256 electionId, address trustee, uint256 setMask, bytes calldata share) internal {
        if (hiddenResultOf[electionId]) revert ProofRequired(); // its partials stay committed (AnonymousBallots)
        Election storage e = _elections[electionId];
        _requireDecryptionPhase(e);
        uint256 index = trusteeIndexPlusOne[electionId][trustee];
        if (index == 0) revert NotTrustee();
        if (sumCommitments[electionId] < thresholdOf[electionId]) revert SumNotAgreed();
        uint256 m = _trustees[electionId].length;
        bytes32 h = keccak256(share);
        e.partialsPublished += 1;
        if (thresholdOf[electionId] == m) {
            if (setMask != 0) revert NotInSet(); // every trustee decrypts: no sets
            if (partialHashOf[electionId][trustee] != bytes32(0)) revert AlreadyPublished();
            partialHashOf[electionId][trustee] = h;
            emit PartialDecryptionPublished(electionId, trustee, h, share);
            return;
        }
        if (setMask >> m != 0 || _popcount(setMask) != m - thresholdOf[electionId] + 1) revert NotInSet();
        if (setMask & (1 << (index - 1)) == 0) revert NotInSet();
        if (setPartialHashOf[electionId][setMask] != bytes32(0)) revert AlreadyPublished();
        setPartialHashOf[electionId][setMask] = h;
        emit SetPartialDecryptionPublished(electionId, trustee, setMask, h, share);
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) ++c;
    }

    function _binomial(uint256 n, uint256 k) internal pure returns (uint256 c) {
        c = 1;
        for (uint256 i = 0; i < k; ++i) c = (c * (n - i)) / (i + 1);
    }

    /// @notice Each trustee recomputes the totals from the public ballots and partial decryptions and submits them.
    /// When k trustees agree, the result is final; any disagreement marks the election as disputed.
    function submitResult(uint256 electionId, uint256[] calldata totals) external {
        Election storage e = _elections[electionId];
        _requireDecryptionPhase(e);
        address trustee = _msgSender();
        if (!isTrustee[electionId][trustee]) revert NotTrustee();
        if (submittedResultOf[electionId][trustee] != bytes32(0)) revert AlreadyPublished();
        if (e.partialsPublished != setCountOf[electionId] || hiddenResultOf[electionId]) revert WrongPhase(); // one partial per set (per trustee for k = m)
        uint256 candidates = _candidates[electionId].length;
        bool anon = anonymousRegistryOf[electionId] != address(0);
        // an anonymous election's last total is the turnout in points, at most the registered voters' points
        if (totals.length != candidates + (anon ? 1 : 0)) revert InvalidTotals();
        uint256 sum;
        for (uint256 i = 0; i < candidates; ++i) {
            sum += totals[i];
        }
        uint256 cap = e.castPoints;
        if (anon) {
            if (totals[candidates] > cap) revert InvalidTotals();
            cap = totals[candidates];
        }
        if (sum > cap) revert InvalidTotals();

        bytes32 h = keccak256(abi.encode(totals));
        submittedResultOf[electionId][trustee] = h;
        emit ResultSubmitted(electionId, trustee, h);
        if (e.resultsSubmitted == 0) {
            e.resultHash = h;
        } else if (e.resultHash != h) {
            e.status = Status.Disputed;
            emit ElectionDisputed(electionId);
            return;
        }
        e.resultsSubmitted += 1;
        if (e.resultsSubmitted == thresholdOf[electionId]) _decide(electionId, e, totals);
    }

    /// @notice Ends an election during its setup after a complaint about a dealer (TrusteeComplaints). A complaint
    /// reveals the complainer's channel seed, and with it every key share sent to the complainer, so the election
    /// cannot go on whatever the verdict; the organisation sets up a new one without the trustee at fault.
    function failSetup(uint256 electionId, address faulty, FailReason reason) external onlyRole(COMPLAINTS_ROLE) {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (keyConfirmations[electionId] == _trustees[electionId].length) revert WrongPhase();
        if (reason < FailReason.BadDealer) revert InvalidConfig();
        e.status = Status.Failed;
        e.failReason = reason;
        faultyTrusteeOf[electionId] = faulty;
        emit ElectionFailed(electionId, reason, new uint256[](0));
    }

    /// @notice Anyone may close an election whose trustees did not finish decrypting in time.
    function failDecryptionTimeout(uint256 electionId) external {
        Election storage e = _elections[electionId];
        if (e.status != Status.Active) revert NotActive();
        if (block.timestamp <= e.config.start + e.config.votingDuration + e.config.decryptionDuration) {
            revert WrongPhase();
        }
        e.status = Status.Failed;
        e.failReason = FailReason.DecryptionTimeout;
        emit ElectionFailed(electionId, FailReason.DecryptionTimeout, new uint256[](0));
    }

    function _decide(uint256 electionId, Election storage e, uint256[] calldata totals) internal {
        _totals[electionId] = totals;
        uint256 candidates = _candidates[electionId].length;
        bool low = anonymousRegistryOf[electionId] != address(0)
            ? totals[candidates] * BPS < uint256(e.config.precision) * e.config.turnoutBps
            : e.castWeight * BPS < e.eligibleWeight * e.config.turnoutBps;
        if (low) return _fail(electionId, e, FailReason.LowTurnout, totals);
        uint256 best;
        uint256 bestIndex;
        bool tie;
        for (uint256 i = 0; i < candidates; ++i) {
            if (totals[i] > best) {
                best = totals[i];
                bestIndex = i;
                tie = false;
            } else if (totals[i] == best) {
                tie = true;
            }
        }
        if (best == 0) return _fail(electionId, e, FailReason.NoVotes, totals);
        if (tie) return _fail(electionId, e, FailReason.Tie, totals);
        _decided(electionId, e, bestIndex, totals);
    }

    /// @notice AnonymousBallots reports the proven outcome of a hidden-result election (spec section 20): 0 decided
    /// (with the winner's index), 1 low turnout, 2 tie, 3 no votes. Its totals stay secret.
    function decideHidden(uint256 electionId, uint8 outcome, uint256 winnerIndex) external {
        Election storage e = _elections[electionId];
        if (msg.sender != anonymousRegistryOf[electionId] || !hiddenResultOf[electionId] || outcome > 4) revert WrongScheme();
        _requireDecryptionPhase(e);
        if (outcome == 4) {
            // trustees submitted different outcomes without an on-chain verifier
            e.status = Status.Disputed;
            emit ElectionDisputed(electionId);
            return;
        }
        uint256[] memory none;
        if (outcome == 0) return _decided(electionId, e, winnerIndex, none);
        _fail(electionId, e, outcome == 1 ? FailReason.LowTurnout : outcome == 2 ? FailReason.Tie : FailReason.NoVotes, none);
    }

    function _decided(uint256 electionId, Election storage e, uint256 winnerIndex, uint256[] memory totals) internal {
        e.status = Status.Decided;
        e.winner = _candidates[electionId][winnerIndex];
        emit ElectionDecided(electionId, e.winner, totals);
        _logHistory(
            keccak256("election.decided"),
            bytes32(electionId),
            bytes32(uint256(uint160(e.winner))),
            _keys1(_unitKey(e.config.contextId))
        );
    }

    function _fail(uint256 electionId, Election storage e, FailReason reason, uint256[] memory totals) internal {
        e.status = Status.Failed;
        e.failReason = reason;
        emit ElectionFailed(electionId, reason, totals);
        _logHistory(
            keccak256("election.failed"),
            bytes32(electionId),
            bytes32(uint256(reason)),
            _keys1(_unitKey(e.config.contextId))
        );
    }

    function _requireDecryptionPhase(Election storage e) internal view {
        if (e.status != Status.Active) revert NotActive();
        uint256 end = e.config.start + e.config.votingDuration;
        if (block.timestamp <= end || block.timestamp > end + e.config.decryptionDuration) revert WrongPhase();
    }

    // ------------------------------------------------------------------ views

    /// @notice keccak256 of the scheme name inside a ballot envelope: pack(["UVB1", schemeName, ciphertext]),
    /// where pack is a big-endian uint32 part count followed by (uint32 length, bytes) parts.
    function ballotSchemeId(bytes calldata ballot) public pure returns (bytes32) {
        if (ballot.length < 16 || uint32(bytes4(ballot[0:4])) != 3 || uint32(bytes4(ballot[4:8])) != 4) {
            return bytes32(0);
        }
        if (bytes4(ballot[8:12]) != bytes4("UVB1")) return bytes32(0);
        uint256 len = uint32(bytes4(ballot[12:16]));
        if (ballot.length < 16 + len) return bytes32(0);
        return keccak256(ballot[16:16 + len]);
    }

    /// @notice The ciphertext inside a ballot envelope (its third part); empty if the envelope is malformed.
    function ballotCiphertext(bytes calldata ballot) public pure returns (bytes calldata ct) {
        if (ballotSchemeId(ballot) == bytes32(0)) return ballot[0:0];
        uint256 off = 16 + uint32(bytes4(ballot[12:16]));
        if (ballot.length < off + 4) return ballot[0:0];
        uint256 len = uint32(bytes4(ballot[off:off + 4]));
        if (ballot.length != off + 4 + len) return ballot[0:0];
        return ballot[off + 4:off + 4 + len];
    }


    function getElection(uint256 electionId) external view returns (Election memory) {
        return _elections[electionId];
    }

    function candidatesOf(uint256 electionId) external view returns (address[] memory) {
        return _candidates[electionId];
    }

    function trusteesOf(uint256 electionId) external view returns (address[] memory) {
        return _trustees[electionId];
    }

    function voterCount(uint256 electionId) external view returns (uint256) {
        return _voters[electionId].length;
    }

    /// @notice The counted ballot set: each voter's latest ballot hash and weight in points.
    function votersPage(uint256 electionId, uint256 offset, uint256 limit)
        external
        view
        returns (address[] memory voters, bytes32[] memory ballotHashes, uint256[] memory points)
    {
        address[] storage all = _voters[electionId];
        uint256 n = offset >= all.length ? 0 : (all.length - offset < limit ? all.length - offset : limit);
        voters = new address[](n);
        ballotHashes = new bytes32[](n);
        points = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            address v = all[offset + i];
            voters[i] = v;
            ballotHashes[i] = ballotHashOf[electionId][v];
            points[i] = pointsOf[electionId][v];
        }
    }

    function totalsOf(uint256 electionId) external view returns (uint256[] memory) {
        return _totals[electionId];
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
