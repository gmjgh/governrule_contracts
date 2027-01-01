// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {EncryptedElection} from "../contracts/elections/EncryptedElection.sol";
import {CryptoSchemeRegistry} from "../contracts/crypto/CryptoSchemeRegistry.sol";
import {IBallotVerifier} from "../contracts/crypto/IBallotVerifier.sol";
import {StarkBallotVerifier} from "../contracts/crypto/StarkBallotVerifier.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";

/// Stands in for the Besu ballot-proof precompile: a "proof" is valid when it is the hash of exactly what the
/// precompile is given, so the test checks that the contract passes the right key, ciphertext, voter and election.
contract MockBallotPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        uint64 election = uint64(bytes8(input[48:56]));
        address voter = address(bytes20(input[56:76]));
        uint256 chunks = uint8(input[76]);
        bytes memory pk;
        for (uint256 i = 0; i < chunks; ++i) {
            address c = address(bytes20(input[77 + 20 * i:97 + 20 * i]));
            bytes memory code = c.code;
            bytes memory part = new bytes(code.length - 1);
            for (uint256 j = 0; j < part.length; ++j) part[j] = code[j + 1];
            pk = bytes.concat(pk, part);
        }
        uint256 off = 77 + 20 * chunks;
        uint256 ctLen = uint32(bytes4(input[off:off + 4]));
        bytes calldata ct = input[off + 4:off + 4 + ctLen];
        bytes calldata proof = input[off + 4 + ctLen:];
        bool ok = keccak256(proof) == keccak256(abi.encodePacked(keccak256(abi.encodePacked(input[0:48], election, voter, pk, ct))));
        return abi.encode(ok ? uint256(1) : uint256(0));
    }
}

/// Accepts a partial decryption proof equal to keccak256 of everything before it in the input.
contract MockPartialPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 off = 80; // params, election, trustee, set mask
        for (uint256 i = 0; i < 3; ++i) {
            off += 4 + uint32(bytes4(input[off:off + 4]));
        }
        bool ok = keccak256(input[off:]) == keccak256(abi.encodePacked(keccak256(input[0:off])));
        return abi.encode(ok ? uint256(1) : uint256(0));
    }
}

contract EncryptedElectionTest is UniversityFixture {
    string internal constant SCHEME = "lwe-regev-v1:n4096-q100";
    string internal constant HYBRID = "hybrid(lwe-regev-v1:n4096-q100+lwe-regev-v1:n4096-goldilocks)";
    EncryptedElection internal elections;
    CryptoSchemeRegistry internal registry;
    address internal t1 = makeAddr("trustee-commission");
    address internal t2 = makeAddr("trustee-students");
    address internal t3 = makeAddr("trustee-union");
    address[] internal cands;
    address[] internal trustees;
    bytes32 internal schemeId;

    function setUp() public {
        _deployOrg();
        registry = CryptoSchemeRegistry(
            _proxy(address(new CryptoSchemeRegistry()), abi.encodeCall(CryptoSchemeRegistry.initialize, (admin)))
        );
        elections = EncryptedElection(
            _proxy(
                address(new EncryptedElection(address(0))),
                abi.encodeCall(EncryptedElection.initialize, (admin, registry))
            )
        );
        vm.prank(admin);
        schemeId = registry.addScheme(SCHEME, keccak256("params"), address(0), "ipfs://spec");
        cands.push(makeAddr("candidate0"));
        cands.push(makeAddr("candidate1"));
        cands.push(makeAddr("candidate2"));
        trustees.push(t1);
        trustees.push(t2);
        trustees.push(t3);
    }

    function _envelope(string memory scheme, bytes memory ciphertext) internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint32(3), uint32(4), "UVB1", uint32(bytes(scheme).length), scheme, uint32(ciphertext.length), ciphertext
        );
    }

    function _create(bytes32 id) internal returns (uint256 electionId) {
        electionId = _createOnly(id);
        _confirmKey(electionId, keccak256("joint public key"));
    }

    function _createOnly(bytes32 id) internal returns (uint256 electionId) {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: id,
            publicKeyHash: keccak256("joint public key"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        electionId = elections.createElection(c, cands, trustees, "Rector election", "ipfs://joint-key");
    }

    function _confirmKey(uint256 electionId, bytes32 keyHash) internal {
        for (uint256 i = 0; i < trustees.length; ++i) {
            vm.prank(trustees[i]);
            elections.confirmPublicKey(electionId, keyHash);
        }
    }

    function _commitSums(uint256 electionId) internal {
        for (uint256 i = 0; i < trustees.length; ++i) {
            vm.prank(trustees[i]);
            elections.commitEncryptedSum(electionId, keccak256("the encrypted sum"));
        }
    }

    function _vote(uint256 electionId, address who, bytes memory ct) internal {
        vm.prank(who);
        elections.castBallot(electionId, _envelope(SCHEME, ct), "");
    }

    function _closeAndPublishPartials(uint256 electionId) internal {
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        _commitSums(electionId);
        for (uint256 i = 0; i < trustees.length; ++i) {
            vm.prank(trustees[i]);
            elections.publishPartialDecryption(electionId, abi.encodePacked("partial", i));
        }
    }

    function _totals(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory t) {
        t = new uint256[](3);
        t[0] = a;
        t[1] = b;
        t[2] = c;
    }

    function test_fullFlowWithWeightsInPointsAndRevote() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "ct-a1");
        _vote(id, a2, "ct-a2");
        _vote(id, s1, "ct-s1");
        _vote(id, st1, "ct-st1-first");
        _vote(id, st1, "ct-st1-second"); // re-vote: replaces, counted once
        assertEq(elections.voterCount(id), 4);
        assertEq(elections.pointsOf(id, a1), 250_000);
        assertEq(elections.pointsOf(id, s1), 100_000);
        assertEq(elections.pointsOf(id, st1), 75_000);
        (, bytes32[] memory hashes, uint256[] memory points) = elections.votersPage(id, 0, 10);
        assertEq(hashes[3], keccak256(_envelope(SCHEME, "ct-st1-second")));
        assertEq(points[3], 75_000);

        _closeAndPublishPartials(id);
        uint256[] memory totals = _totals(500_000, 100_000, 75_000);
        vm.prank(t1);
        elections.submitResult(id, totals);
        vm.prank(t2);
        elections.submitResult(id, totals);
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Active));
        vm.prank(t3);
        elections.submitResult(id, totals);
        EncryptedElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(EncryptedElection.Status.Decided));
        assertEq(e.winner, cands[0]);
        assertEq(elections.totalsOf(id)[1], 100_000);
    }

    function test_trusteesDisagreeingMarksDispute() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x");
        _vote(id, a2, "y");
        _vote(id, a3, "z");
        _closeAndPublishPartials(id);
        vm.prank(t1);
        elections.submitResult(id, _totals(500_000, 250_000, 0));
        vm.prank(t2);
        elections.submitResult(id, _totals(250_000, 500_000, 0));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Disputed));
    }

    function test_totalsAboveCastWeightRejected() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x");
        _closeAndPublishPartials(id);
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.InvalidTotals.selector);
        elections.submitResult(id, _totals(250_001, 0, 0));
    }

    function test_resultNeedsEveryPartialFirst() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        _commitSums(id);
        vm.prank(t1);
        elections.publishPartialDecryption(id, "p1");
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.WrongPhase.selector);
        elections.submitResult(id, _totals(250_000, 0, 0));
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(EncryptedElection.NotTrustee.selector);
        elections.publishPartialDecryption(id, "p");
    }

    function test_lowTurnoutFails() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x"); // 25% of the eligible weight, needs 50%
        _closeAndPublishPartials(id);
        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(trustees[i]);
            elections.submitResult(id, _totals(250_000, 0, 0));
        }
        EncryptedElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(EncryptedElection.Status.Failed));
        assertEq(uint8(e.failReason), uint8(EncryptedElection.FailReason.LowTurnout));
    }

    function test_decryptionTimeout() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x");
        vm.warp(vm.getBlockTimestamp() + 3 days + 2);
        elections.failDecryptionTimeout(id);
        assertEq(uint8(elections.getElection(id).failReason), uint8(EncryptedElection.FailReason.DecryptionTimeout));
    }

    function test_ballotMustNameTheElectionsSchemeAndVoterMustBeEligible() public {
        uint256 id = _create(schemeId);
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.WrongScheme.selector);
        elections.castBallot(id, _envelope("lwe-regev-v1:dev-n128", "x"), "");
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.WrongScheme.selector);
        elections.castBallot(id, "not an envelope", "");
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(EncryptedElection.NotEligible.selector);
        elections.castBallot(id, _envelope(SCHEME, "x"), "");
    }

    // ------------------------------------------------------------------ crypto agility

    function test_replacingTheScheme() public {
        uint256 running = _create(schemeId);
        vm.startPrank(admin);
        bytes32 hybridId = registry.addScheme(HYBRID, keccak256("hybrid params"), address(0), "ipfs://hybrid-spec");
        registry.setStatus(schemeId, CryptoSchemeRegistry.Status.Deprecated, keccak256("superseded by the hybrid"));
        vm.stopPrank();

        // the running election finishes on its old scheme
        _vote(running, a1, "still fine");

        // new elections must use the new scheme
        vm.expectRevert(abi.encodeWithSelector(EncryptedElection.SchemeNotUsable.selector, schemeId));
        _createOnly(schemeId);
        uint256 next = _create(hybridId);
        vm.prank(a1);
        elections.castBallot(next, _envelope(HYBRID, "hybrid ct"), "");
        assertEq(registry.schemeCount(), 2);
    }

    function test_brokenSchemeStopsBallotsAndCannotBeRevived() public {
        uint256 id = _create(schemeId);
        vm.prank(admin);
        registry.setStatus(schemeId, CryptoSchemeRegistry.Status.Broken, keccak256("practical attack published"));
        vm.prank(a1);
        vm.expectRevert(abi.encodeWithSelector(EncryptedElection.SchemeBroken.selector, schemeId));
        elections.castBallot(id, _envelope(SCHEME, "x"), "");
        vm.prank(admin);
        vm.expectRevert(CryptoSchemeRegistry.InvalidScheme.selector);
        registry.setStatus(schemeId, CryptoSchemeRegistry.Status.Active, bytes32(0));
        vm.prank(admin);
        elections.cancel(id, keccak256("re-run with a new scheme"));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Canceled));
    }

    bytes internal constant PARAMS = hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    function _proofFor(bytes memory pk, bytes memory ct, address voter, uint256 id) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(PARAMS, uint64(id), voter, pk, ct)));
    }

    /// A key large enough to need several chunks, and an election whose scheme has the STARK verifier.
    function _provenElection() internal returns (uint256 id, bytes memory key) {
        vm.etch(address(0xBA11), address(new MockBallotPrecompile()).code);
        StarkBallotVerifier v = new StarkBallotVerifier(PARAMS, address(0));
        vm.prank(admin);
        registry.setVerifier(schemeId, address(v));
        key = new bytes(60_000);
        for (uint256 i = 0; i < key.length; ++i) key[i] = bytes1(uint8(i * 7));
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(key),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        id = elections.createElection(c, cands, trustees, "Proven", "ipfs://k");
        assertTrue(elections.partialProofsRequired(id));
        // the verifier checks partials too, so the key shares must be registered before anyone confirms
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.KeySharesMissing.selector);
        elections.confirmPublicKey(id, c.publicKeyHash);
        uint256[] memory ids = new uint256[](3);
        bytes32[] memory hashes = new bytes32[](3);
        for (uint256 i = 0; i < 3; ++i) {
            ids[i] = i;
            hashes[i] = keccak256(abi.encodePacked("key share ", i));
        }
        vm.prank(admin);
        elections.registerKeyShares(id, ids, hashes);
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.AlreadyPublished.selector);
        elections.registerKeyShares(id, ids, hashes);
        _confirmKey(id, c.publicKeyHash);
    }

    function _partialProof(uint256 id, address trustee, uint32 mask, bytes memory key, bytes memory sum, bytes memory d)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory input = abi.encodePacked(
            PARAMS, uint64(id), trustee, mask, uint32(key.length), key, uint32(sum.length), sum, uint32(d.length), d
        );
        return abi.encodePacked(keccak256(input));
    }

    function test_onlyProvenPartialsCountWhenTheVerifierChecksThem() public {
        vm.etch(address(0xBA12), address(new MockPartialPrecompile()).code);
        (uint256 id, bytes memory key) = _provenElection();
        _storeKey(id, key);
        bytes memory ct = "ciphertext";
        vm.prank(a1);
        elections.castBallot(id, _envelope(SCHEME, ct), _proofFor(key, ct, a1, id));
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        bytes memory sum = "the encrypted sum";
        _commitSums(id);
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.ProofRequired.selector);
        elections.publishPartialDecryption(id, "p1");
        bytes memory share0 = abi.encodePacked("key share ", uint256(0));
        bytes memory share1 = abi.encodePacked("key share ", uint256(1));
        vm.startPrank(t1);
        vm.expectRevert(EncryptedElection.WrongKeyShare.selector); // t2's key share
        elections.publishProvenPartialDecryption(id, 0, "p1", share1, sum, _partialProof(id, t1, 0, share1, sum, "p1"));
        vm.expectRevert(EncryptedElection.WrongSum.selector);
        elections.publishProvenPartialDecryption(id, 0, "p1", share0, "another sum", hex"00");
        vm.expectRevert(EncryptedElection.InvalidProof.selector); // the proof is for another partial
        elections.publishProvenPartialDecryption(id, 0, "p1", share0, sum, _partialProof(id, t1, 0, share0, sum, "p0"));
        vm.expectRevert(EncryptedElection.InvalidProof.selector); // or for another trustee
        elections.publishProvenPartialDecryption(id, 0, "p1", share0, sum, _partialProof(id, t2, 0, share0, sum, "p1"));
        elections.publishProvenPartialDecryption(id, 0, "p1", share0, sum, _partialProof(id, t1, 0, share0, sum, "p1"));
        vm.expectRevert(EncryptedElection.AlreadyPublished.selector);
        elections.publishProvenPartialDecryption(id, 0, "p1", share0, sum, _partialProof(id, t1, 0, share0, sum, "p1"));
        vm.stopPrank();
        assertEq(elections.partialHashOf(id, t1), keccak256("p1"));
        assertEq(elections.getElection(id).partialsPublished, 1);
    }

    function test_withoutVerifierAProvenPartialGoesToTheLog() public {
        uint256 id = _createOnly(schemeId);
        uint256[] memory ids = new uint256[](3);
        bytes32[] memory hashes = new bytes32[](3);
        for (uint256 i = 0; i < 3; ++i) {
            ids[i] = i;
            hashes[i] = keccak256(abi.encodePacked("share", i));
        }
        vm.prank(admin);
        elections.registerKeyShares(id, ids, hashes);
        _confirmKey(id, keccak256("joint public key"));
        _vote(id, a1, "x");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        _commitSums(id);
        vm.expectEmit(true, true, false, true, address(elections));
        emit EncryptedElection.PartialDecryptionProof(id, t2, 0, keccak256("p"), abi.encodePacked("share", uint256(1)), hex"abcd");
        vm.prank(t2);
        elections.publishProvenPartialDecryption(
            id, 0, "p", abi.encodePacked("share", uint256(1)), "the encrypted sum", hex"abcd"
        );
        // unproven partials are still accepted on such a chain
        vm.prank(t1);
        elections.publishPartialDecryption(id, "q");
    }

    function test_trusteesExchangeSealedKeySharesBeforeConfirming() public {
        uint256 id = _createOnly(schemeId);
        bytes memory ek = new bytes(1184);
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.KeySharesMissing.selector); // t2 has no channel key yet
        elections.postKeyBundle(id, 1, "sealed");
        vm.prank(t2);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.registerChannelKey(id, new bytes(1000)); // not an ML-KEM-768 key
        vm.prank(t2);
        elections.registerChannelKey(id, ek);
        vm.prank(t2);
        vm.expectRevert(EncryptedElection.AlreadyPublished.selector);
        elections.registerChannelKey(id, ek);
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.NotTrustee.selector);
        elections.registerChannelKey(id, ek);
        vm.startPrank(t1);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.postKeyBundle(id, 0, "to myself");
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.postKeyBundle(id, 3, "no such trustee");
        vm.expectEmit(true, true, true, true, address(elections));
        emit EncryptedElection.KeyBundlePosted(id, t1, 1, "sealed");
        elections.postKeyBundle(id, 1, "sealed");
        vm.expectRevert(EncryptedElection.AlreadyPublished.selector);
        elections.postKeyBundle(id, 1, "again");
        vm.stopPrank();
        assertEq(elections.keyBundleHashOf(id, t1, 1), keccak256("sealed"));
        // once a key is confirmed the setup is closed
        _confirmKey(id, keccak256("joint public key"));
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.WrongPhase.selector);
        elections.registerChannelKey(id, ek);
    }

    function test_anElectionHasAtMostSixPartials() public {
        address[] memory seven = new address[](7);
        for (uint256 i = 0; i < 7; ++i) seven[i] = makeAddr(string(abi.encodePacked("trustee", i)));
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256("k"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 0,
            precision: 1_000_000,
            threshold: 4 // each trustee is in C(6, 3) = 20 sets
        });
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.createElection(c, cands, seven, "4 of 7", "");
        c.threshold = 2; // C(7, 1) = 7 sets: k - 1 trustees could publish 6 of them and move a total
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.createElection(c, cands, seven, "2 of 7", "");
        address[] memory six = new address[](6);
        for (uint256 i = 0; i < 6; ++i) six[i] = seven[i];
        vm.prank(admin);
        elections.createElection(c, cands, six, "2 of 6", ""); // C(6, 1) = 6 sets
        c.threshold = 0;
        vm.prank(admin);
        elections.createElection(c, cands, six, "6 of 6", "");
    }

    function _storeKey(uint256 id, bytes memory key) internal {
        uint256 chunk = 24_000;
        for (uint256 i = 0; i * chunk < key.length; ++i) {
            uint256 end = (i + 1) * chunk < key.length ? (i + 1) * chunk : key.length;
            bytes memory part = new bytes(end - i * chunk);
            for (uint256 j = 0; j < part.length; ++j) part[j] = key[i * chunk + j];
            vm.prank(t1);
            elections.storePublicKeyChunk(id, i, part);
        }
        elections.sealPublicKey(id);
    }

    function test_schemeVerifierChecksProofsOnChain() public {
        (uint256 id, bytes memory key) = _provenElection();
        bytes memory ct = "ciphertext";
        // no ballot before the key is on chain
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.PublicKeyNotStored.selector);
        elections.castBallot(id, _envelope(SCHEME, ct), _proofFor(key, ct, a1, id));
        _storeKey(id, key);
        assertEq(keccak256(elections.publicKeyOf(id)), keccak256(key));

        vm.prank(a1);
        vm.expectRevert(EncryptedElection.InvalidProof.selector);
        elections.castBallot(id, _envelope(SCHEME, ct), hex"00");
        // a proof made for another voter does not count for a1
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.InvalidProof.selector);
        elections.castBallot(id, _envelope(SCHEME, ct), _proofFor(key, ct, a2, id));
        vm.prank(a1);
        elections.castBallot(id, _envelope(SCHEME, ct), _proofFor(key, ct, a1, id));
        assertEq(elections.voterCount(id), 1);
    }

    function test_publicKeyChunksAreCheckedAndOnlyTrusteesUpload() public {
        (uint256 id, bytes memory key) = _provenElection();
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.NotOrganiserOrTrustee.selector);
        elections.storePublicKeyChunk(id, 0, "junk");
        vm.prank(t1);
        elections.storePublicKeyChunk(id, 0, "wrong key");
        vm.expectRevert(EncryptedElection.WrongPublicKey.selector);
        elections.sealPublicKey(id);
        _storeKey(id, key); // index 0 restarts the upload
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.PublicKeyAlreadyStored.selector);
        elections.storePublicKeyChunk(id, 0, "late");
    }

    function test_replacingAVerifierDoesNotChangeARunningElection() public {
        (uint256 id, bytes memory key) = _provenElection();
        _storeKey(id, key);
        vm.prank(admin);
        registry.setVerifier(schemeId, address(0));
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.InvalidProof.selector);
        elections.castBallot(id, _envelope(SCHEME, "ct"), "");
    }

    function test_withoutVerifierTheProofGoesToTheLog() public {
        uint256 id = _create(schemeId);
        bytes32 h = keccak256(_envelope(SCHEME, "ct"));
        vm.expectEmit(address(elections));
        emit EncryptedElection.BallotProof(id, a1, h, hex"beef");
        vm.prank(a1);
        elections.castBallot(id, _envelope(SCHEME, "ct"), hex"beef");
    }

    function test_noCancelAfterVotingUnlessTheSchemeIsBroken() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "ct");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.CancelTooLate.selector);
        elections.cancel(id, bytes32(0));
        vm.prank(admin);
        registry.setStatus(schemeId, CryptoSchemeRegistry.Status.Broken, keccak256("attack"));
        vm.prank(admin);
        elections.cancel(id, bytes32(0));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Canceled));
    }

    function test_reVotesAreLimited() public {
        uint256 id = _create(schemeId);
        for (uint256 i = 0; i < elections.MAX_BALLOTS_PER_VOTER(); ++i) _vote(id, a1, abi.encodePacked("ct", i));
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.TooManyBallots.selector);
        elections.castBallot(id, _envelope(SCHEME, "one too many"), "");
    }

    function test_keyUploadIsCapped() public {
        (uint256 id,) = _provenElection();
        uint256 cap = elections.MAX_KEY_CHUNKS();
        for (uint256 i = 0; i < cap; ++i) {
            vm.prank(t1);
            elections.storePublicKeyChunk(id, i, hex"01");
        }
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.TooManyKeyChunks.selector);
        elections.storePublicKeyChunk(id, cap, hex"01");
        vm.prank(t1);
        elections.storePublicKeyChunk(id, 0, hex"02"); // a restart is still possible
    }

    function test_ineligibleCallerIsRefusedBeforeAnyProofCheck() public {
        (uint256 id,) = _provenElection(); // key not stored: a proof check would revert with PublicKeyNotStored
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(EncryptedElection.NotEligible.selector);
        elections.castBallot(id, _envelope(SCHEME, "ct"), hex"00");
    }

    function test_precisionMustStayBelowThePlaintextModulus() public {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256("k"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1 << 20,
            threshold: 0
        });
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.createElection(c, cands, trustees, "x", "");
    }

    function test_ballotCiphertextParser() public view {
        assertEq(elections.ballotCiphertext(_envelope(SCHEME, "abc")), bytes("abc"));
        assertEq(elections.ballotCiphertext(abi.encodePacked(_envelope(SCHEME, "abc"), hex"00")).length, 0);
        assertEq(elections.ballotCiphertext(hex"0000").length, 0);
    }

    function test_onlyGovernanceManagesSchemes() public {
        vm.prank(a1);
        vm.expectRevert();
        registry.addScheme("rogue", keccak256("p"), address(0), "");
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(CryptoSchemeRegistry.SchemeExists.selector, schemeId));
        registry.addScheme(SCHEME, keccak256("p2"), address(0), "");
    }

    function test_publicKeyMustMatchItsHash() public {
        uint256 id = _create(schemeId);
        vm.expectRevert(EncryptedElection.WrongPublicKey.selector);
        elections.publishPublicKey(id, "another key");
        elections.publishPublicKey(id, "joint public key");
    }

    /// @dev A hybrid n4096 + n2048 ballot is about 66 KiB (see the pqballot benchmark).
    function test_gasOfAFullSizeBallot() public {
        uint256 id = _create(schemeId);
        bytes memory ct = new bytes(66 * 1024);
        for (uint256 i = 0; i < ct.length; i += 32) {
            bytes32 r = keccak256(abi.encode(i));
            assembly {
                mstore(add(add(ct, 32), i), r)
            }
        }
        bytes memory ballot = _envelope(SCHEME, ct);
        vm.prank(a1);
        uint256 before = gasleft();
        elections.castBallot(id, ballot, "");
        uint256 used = before - gasleft();
        emit log_named_uint("execution gas for a 66 KiB ballot (calldata cost comes on top)", used);
        assertLt(used, 3_000_000);
    }

    function test_envelopeParserMatchesTheLibraryFormat() public view {
        assertEq(elections.ballotSchemeId(_envelope(SCHEME, "abc")), keccak256(bytes(SCHEME)));
    }

    // Review 4: the organiser alone cannot fix the key, and trustees decrypt only a sum they all agree on.
    function test_votingWaitsForEveryTrusteeToConfirmTheKey() public {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256("joint public key"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        uint256 id = elections.createElection(c, cands, trustees, "x", "");
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.WrongPublicKey.selector);
        elections.confirmPublicKey(id, keccak256("a key the organiser knows the secret of"));
        vm.prank(t1);
        elections.confirmPublicKey(id, c.publicKeyHash);
        vm.prank(t2);
        elections.confirmPublicKey(id, c.publicKeyHash);
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.KeyNotConfirmed.selector);
        elections.castBallot(id, _envelope(SCHEME, "x"), "");
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.NotTrustee.selector);
        elections.confirmPublicKey(id, c.publicKeyHash);
        vm.prank(t3);
        elections.confirmPublicKey(id, c.publicKeyHash);
        _vote(id, a1, "x");
    }

    function test_noPartialBeforeTheSumIsAgreedAndDisagreementDisputes() public {
        uint256 id = _create(schemeId);
        _vote(id, a1, "x");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(t1);
        elections.commitEncryptedSum(id, keccak256("sum"));
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.SumNotAgreed.selector);
        elections.publishPartialDecryption(id, "p1");
        vm.prank(t2);
        elections.commitEncryptedSum(id, keccak256("one voter's ballot"));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Disputed));
        vm.prank(t3);
        vm.expectRevert(EncryptedElection.NotActive.selector);
        elections.publishPartialDecryption(id, "p3");
    }

    // k of m trustees: 2 of 3 decrypt with the third absent, one partial per set of two trustees.
    function test_twoOfThreeTrusteesDecryptWithoutTheThird() public {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256("joint public key"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 0,
            precision: 1_000_000,
            threshold: 2
        });
        vm.prank(admin);
        uint256 id = elections.createElection(c, cands, trustees, "2 of 3", "");
        assertEq(elections.thresholdOf(id), 2);
        assertEq(elections.setCountOf(id), 3);
        _confirmKey(id, c.publicKeyHash);
        _vote(id, a1, "x");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(t1);
        elections.commitEncryptedSum(id, keccak256("sum"));
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.SumNotAgreed.selector); // one commitment is not k
        elections.publishSetPartialDecryption(id, 3, "p");
        vm.prank(t2);
        elections.commitEncryptedSum(id, keccak256("sum"));
        // t3 is absent; t1 covers sets {1,2} and {1,3}, t2 covers {2,3}
        vm.startPrank(t1);
        vm.expectRevert(EncryptedElection.NotInSet.selector);
        elections.publishSetPartialDecryption(id, 6, "p"); // t1 is not in {2,3}
        vm.expectRevert(EncryptedElection.NotInSet.selector);
        elections.publishSetPartialDecryption(id, 7, "p"); // not a set of two
        elections.publishSetPartialDecryption(id, 3, "p12");
        elections.publishSetPartialDecryption(id, 5, "p13");
        vm.stopPrank();
        vm.prank(t2);
        vm.expectRevert(EncryptedElection.AlreadyPublished.selector);
        elections.publishSetPartialDecryption(id, 3, "again");
        vm.prank(t2);
        elections.publishSetPartialDecryption(id, 6, "p23");
        vm.prank(t1);
        elections.submitResult(id, _totals(250_000, 0, 0));
        vm.prank(t2);
        elections.submitResult(id, _totals(250_000, 0, 0));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Decided));
    }

    function test_thresholdAboveTrusteeCountRefused() public {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256("k"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 0,
            precision: 1_000_000,
            threshold: 4
        });
        vm.prank(admin);
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.createElection(c, cands, trustees, "x", "");
    }
}
