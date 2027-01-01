// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC2771Context} from "@openzeppelin/contracts/metatx/ERC2771Context.sol";
import {EncryptedElection} from "./EncryptedElection.sol";
import {IDealingJudge} from "../crypto/IDealingJudge.sol";

/// @notice Complaints about dealers in k-of-m encrypted elections (spec section 17). With k < m trustees, the lowest
/// member of each set deals the set's key share to the others, sealed to each recipient's channel key
/// (EncryptedElection.postKeyBundle). A recipient whose share is wrong complains here before it confirms the
/// election's key, revealing its 64-byte channel seed. The election's verifier judges the complaint when it can
/// (IDealingJudge, the Universitas precompile at 0xBA13): the election then fails naming the dealer, or naming the
/// complainer when the dealing was right. Without a judge the election fails as disputed, and anyone judges the
/// evidence in DealingComplaint off chain (packages/pqballot, judgeDealing). Either way the setup ends, because the
/// seed exposes every share sent to the complainer.
///
/// It holds no state and no funds: to replace it, grant COMPLAINTS_ROLE to another one.
contract TrusteeComplaints is ERC2771Context {
    EncryptedElection public immutable elections;

    uint256 public constant CHANNEL_KEY_BYTES = 1184;
    uint256 public constant SEED_BYTES = 64;

    /// @notice The evidence: with the complainer's ChannelKeyRegistered and the dealer's KeyBundlePosted events,
    /// everything judgeDealing needs.
    event DealingComplaint(
        uint256 indexed electionId,
        uint256 indexed dealer,
        uint256 indexed recipient,
        bytes channelSeed,
        uint256[] masks,
        bytes[] publicShares,
        uint8 verdict
    );

    error NotTrustee();
    error NotActive();
    error WrongPhase();
    error BadComplaint();

    constructor(EncryptedElection elections_, address forwarder) ERC2771Context(forwarder) {
        elections = elections_;
    }

    /// @param dealer the dealer's trustee index
    /// @param encapsulationKey the complainer's registered channel key (its hash is checked)
    /// @param channelSeed the complainer's channel seed for this election, revealed
    /// @param sealedBundle the bundle the dealer posted to the complainer (its hash is checked)
    /// @param masks the sets the dealer deals to the complainer, increasing (every one of them)
    /// @param publicShares each set's registered public share (their hashes are checked)
    /// @return verdict 1 the dealer is at fault, 2 the complainer is, 0 not judged on chain
    struct Ctx {
        uint256 electionId;
        uint256 m;
        uint256 k;
        uint256 dealer;
        uint256 recipient;
        address complainer;
        address dealerAddress;
    }

    function complainAboutDealer(
        uint256 electionId,
        uint256 dealer,
        bytes calldata encapsulationKey,
        bytes calldata channelSeed,
        bytes calldata sealedBundle,
        uint256[] calldata masks,
        bytes[] calldata publicShares
    ) external returns (uint8 verdict) {
        Ctx memory c = _context(electionId, dealer);
        EncryptedElection e = elections;
        if (encapsulationKey.length != CHANNEL_KEY_BYTES || channelSeed.length != SEED_BYTES) revert BadComplaint();
        if (keccak256(encapsulationKey) != e.channelKeyHashOf(electionId, c.complainer)) revert BadComplaint();
        bytes32 bundleHash = e.keyBundleHashOf(electionId, c.dealerAddress, c.recipient);
        if (bundleHash == bytes32(0) || keccak256(sealedBundle) != bundleHash) revert BadComplaint();
        _checkSets(c, masks, publicShares);

        address verifier = e.verifierOf(electionId);
        bool judged;
        if (verifier.code.length != 0) {
            try IDealingJudge(verifier).supportsDealingJudge() returns (bool yes) {
                judged = yes;
            } catch {}
        }
        if (judged) {
            bytes memory input = _input(c, encapsulationKey, channelSeed, sealedBundle, masks.length);
            for (uint256 i = 0; i < masks.length; ++i) {
                input = bytes.concat(input, bytes4(uint32(masks[i])), bytes4(uint32(publicShares[i].length)), publicShares[i]);
            }
            verdict = IDealingJudge(verifier).judgeDealing(input);
            if (verdict == 0) revert BadComplaint();
        }
        // one call site: solc 0.8.26 (via IR) fails to assemble this contract with one per verdict
        (address faulty, EncryptedElection.FailReason reason) = verdict == 1
            ? (c.dealerAddress, EncryptedElection.FailReason.BadDealer)
            : verdict == 2
                ? (c.complainer, EncryptedElection.FailReason.FalseComplaint)
                : (address(0), EncryptedElection.FailReason.DealingDisputed);
        e.failSetup(electionId, faulty, reason);
        emit DealingComplaint(electionId, dealer, c.recipient, channelSeed, masks, publicShares, verdict);
    }

    function _context(uint256 electionId, uint256 dealer) internal view returns (Ctx memory c) {
        EncryptedElection e = elections;
        c.electionId = electionId;
        c.complainer = _msgSender();
        uint256 index = e.trusteeIndexPlusOne(electionId, c.complainer);
        if (index == 0) revert NotTrustee();
        c.recipient = index - 1;
        address[] memory trustees = e.trusteesOf(electionId);
        c.m = trustees.length;
        c.k = e.thresholdOf(electionId);
        c.dealer = dealer;
        if (e.getElection(electionId).status != EncryptedElection.Status.Active) revert NotActive();
        // before the complainer confirms the key: once every trustee has confirmed, voting can start
        if (!e.keySharesRegistered(electionId) || e.keyConfirmedBy(electionId, c.complainer)) revert WrongPhase();
        if (c.k >= c.m || dealer >= c.recipient) revert BadComplaint(); // the dealer is the lowest member of its sets
        c.dealerAddress = trustees[dealer];
    }

    /// The sets of m - k + 1 trustees whose lowest member is the dealer and which contain the recipient: exactly
    /// C(m - dealer - 2, m - k - 1) of them, given increasing, each with its registered public share.
    function _checkSets(Ctx memory c, uint256[] calldata masks, bytes[] calldata publicShares) internal view {
        if (masks.length != publicShares.length || masks.length != _choose(c.m - c.dealer - 2, c.m - c.k - 1)) {
            revert BadComplaint();
        }
        uint256 previous;
        for (uint256 i = 0; i < masks.length; ++i) {
            uint256 mask = masks[i];
            if (
                mask <= previous || mask >> c.m != 0 || _popcount(mask) != c.m - c.k + 1
                    || mask & ((1 << c.dealer) - 1) != 0 || mask & (1 << c.dealer) == 0 || mask & (1 << c.recipient) == 0
            ) revert BadComplaint();
            if (keccak256(publicShares[i]) != elections.keyShareHashOf(c.electionId, mask)) revert BadComplaint();
            previous = mask;
        }
    }

    function _input(Ctx memory c, bytes calldata encapsulationKey, bytes calldata channelSeed, bytes calldata sealedBundle, uint256 count)
        internal
        view
        returns (bytes memory)
    {
        bytes memory head = abi.encodePacked(
            uint64(block.chainid), address(elections), c.electionId, uint8(c.m), uint8(c.k), uint8(c.dealer), uint8(c.recipient)
        );
        return bytes.concat(head, channelSeed, encapsulationKey, bytes4(uint32(sealedBundle.length)), sealedBundle, bytes1(uint8(count)));
    }

    function _choose(uint256 n, uint256 r) internal pure returns (uint256 c) {
        if (r > n) return 0;
        c = 1;
        for (uint256 i = 0; i < r; ++i) c = c * (n - i) / (i + 1);
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) ++c;
    }
}
