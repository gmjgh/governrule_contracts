// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {EncryptedElection} from "../contracts/elections/EncryptedElection.sol";
import {AnonymousBallots} from "../contracts/elections/AnonymousBallots.sol";
import {CryptoSchemeRegistry} from "../contracts/crypto/CryptoSchemeRegistry.sol";
import {StarkBallotVerifier} from "../contracts/crypto/StarkBallotVerifier.sol";
import {IHiddenResultVerifier} from "../contracts/crypto/IHiddenResultVerifier.sol";
import {IAnonymousBallotVerifier} from "../contracts/crypto/IAnonymousBallotVerifier.sol";
import {Poseidon2Goldilocks} from "../contracts/libraries/Poseidon2Goldilocks.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";

/// Stands in for the anonymous-ballot precompile (0xBA14): a proof is valid when it is the hash of everything the
/// precompile gets before it, so the test checks that the contract passes the election, nullifier, key chunks,
/// statement and ciphertext.
contract MockAnonymousPrecompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 chunks = uint8(input[88]);
        uint256 off = 89 + 20 * chunks;
        off += 2 + uint16(bytes2(input[off:off + 2]));
        off += 4 + uint32(bytes4(input[off:off + 4]));
        bool ok = keccak256(input[off:]) == keccak256(abi.encodePacked(keccak256(input[0:off])));
        return abi.encode(ok ? uint256(1) : uint256(0));
    }
}

/// Checks anonymous ballots through StarkBallotVerifier but does not take partial decryption proofs, so the
/// election's decryption works as in the public-weight tests.
contract AnonymousOnlyVerifier is IAnonymousBallotVerifier {
    StarkBallotVerifier internal immutable inner;

    constructor(StarkBallotVerifier inner_) {
        inner = inner_;
    }

    function verifyAnonymousBallot(uint256 a, bytes32 b, address[] calldata c, bytes calldata d, bytes calldata e, bytes calldata f)
        external
        view
        returns (bool)
    {
        return inner.verifyAnonymousBallot(a, b, c, d, e, f);
    }
}

/// Accepts a hidden-result proof that is the hash of everything it is checked against, and delegates ballots.
contract HiddenTestVerifier is IAnonymousBallotVerifier, IHiddenResultVerifier {
    StarkBallotVerifier internal immutable inner;

    constructor(StarkBallotVerifier inner_) {
        inner = inner_;
    }

    function supportsHiddenResults() external pure returns (bool) {
        return true;
    }

    function verifyAnonymousBallot(uint256 a, bytes32 b, address[] calldata c, bytes calldata d, bytes calldata e, bytes calldata f)
        external
        view
        returns (bool)
    {
        return inner.verifyAnonymousBallot(a, b, c, d, e, f);
    }

    function verifyHiddenPartial(uint256 a, address b, uint32 c, bytes calldata d, bytes calldata e, bytes calldata f, bytes calldata proof)
        external
        pure
        returns (bool)
    {
        return keccak256(proof) == keccak256(abi.encode(a, b, c, d, e, f));
    }

    function verifyOutcome(uint256 a, bytes calldata b, bytes calldata c, bytes calldata proof) external pure returns (bool) {
        return keccak256(proof) == keccak256(abi.encode(a, b, c));
    }
}

/// Stands in for the Poseidon2 precompile (0xBA15) with the Solidity code.
contract MockPoseidon2Precompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encodePacked(Poseidon2Goldilocks.compress(bytes32(input[0:32]), bytes32(input[32:64])));
    }
}

contract AnonymousBallotsTest is UniversityFixture {
    string internal constant SCHEME = "lwe-regev-v1:n4096-goldilocks";
    bytes internal constant KEY = "joint public key with one slot more than the candidates";
    address internal constant PRECOMPILE = address(0xA000);
    EncryptedElection internal elections;
    AnonymousBallots internal anon;
    CryptoSchemeRegistry internal registry;
    StarkBallotVerifier internal verifier;
    address internal t1 = makeAddr("trustee-commission");
    address internal t2 = makeAddr("trustee-students");
    address[] internal cands;
    address[] internal trustees;
    bytes32 internal schemeId;
    bytes internal params = new bytes(48);
    string internal json;

    function setUp() public {
        _deployOrg();
        registry = CryptoSchemeRegistry(
            _proxy(address(new CryptoSchemeRegistry()), abi.encodeCall(CryptoSchemeRegistry.initialize, (admin)))
        );
        elections = EncryptedElection(
            _proxy(address(new EncryptedElection(address(0))), abi.encodeCall(EncryptedElection.initialize, (admin, registry)))
        );
        anon = new AnonymousBallots(elections, address(0), address(0));
        verifier = new StarkBallotVerifier(params, PRECOMPILE);
        vm.etch(address(uint160(PRECOMPILE) + 3), address(new MockAnonymousPrecompile()).code);
        vm.startPrank(admin);
        schemeId = registry.addScheme(SCHEME, keccak256("params"), address(new AnonymousOnlyVerifier(verifier)), "ipfs://spec");
        elections.grantRole(elections.ORGANISER_ROLE(), address(anon));
        elections.grantRole(elections.ANONYMOUS_ROLE(), address(anon));
        vm.stopPrank();
        cands.push(makeAddr("candidate0"));
        cands.push(makeAddr("candidate1"));
        trustees.push(t1);
        trustees.push(t2);
        json = vm.readFile("test/data/poseidon2-vectors.json");
    }

    // ------------------------------------------------------------------ Poseidon2

    function test_poseidon2_matches_the_rust_implementation() public view {
        uint256[8] memory st;
        string[] memory input = vm.parseJsonStringArray(json, ".permIn");
        string[] memory output = vm.parseJsonStringArray(json, ".permOut");
        for (uint256 i = 0; i < 8; ++i) st[i] = vm.parseUint(input[i]);
        Poseidon2Goldilocks.permute(st);
        for (uint256 i = 0; i < 8; ++i) assertEq(st[i], vm.parseUint(output[i]), "permutation");
        bytes32 left = vm.parseJsonBytes32(json, ".left");
        bytes32 right = vm.parseJsonBytes32(json, ".right");
        assertEq(Poseidon2Goldilocks.compress(left, right), vm.parseJsonBytes32(json, ".compressed"), "compression");
        bytes32[] memory zeros = vm.parseJsonBytes32Array(json, ".zeros");
        for (uint256 d = 0; d < 16; ++d) {
            assertEq(Poseidon2Goldilocks.zero(d), zeros[d]);
            assertEq(Poseidon2Goldilocks.compress(zeros[d], zeros[d]), zeros[d + 1]);
        }
    }

    function test_compression_gas() public {
        bytes32 a = vm.parseJsonBytes32(json, ".left");
        uint256 g = gasleft();
        Poseidon2Goldilocks.compress(a, a);
        emit log_named_uint("gas per Poseidon2 compression", g - gasleft());
    }

    // ------------------------------------------------------------------ registration

    function _create(uint64 start) internal returns (uint256 id) {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(KEY),
            start: start,
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        id = anon.createAnonymousElection(c, cands, trustees, "Rector election, secret weights", "ipfs://key", new uint32[](0), false);
    }

    function _leaves() internal view returns (bytes32[] memory) {
        return vm.parseJsonBytes32Array(json, ".leaves");
    }

    /// Three academics (250,000 points each), one other staff (100,000), two students (75,000 each).
    function _registerAll(uint256 id) internal {
        bytes32[] memory l = _leaves();
        address[6] memory voters = [a1, a2, a3, s1, st1, st2];
        for (uint256 i = 0; i < 6; ++i) {
            vm.prank(voters[i]);
            anon.register(id, i < 5 ? l[i] : bytes32(uint256(keccak256("st2 leaf")) >> 64));
        }
    }

    function test_registration_builds_one_tree_per_weight_class() public {
        uint256 id = _create(uint64(vm.getBlockTimestamp() + 1 days));
        assertEq(elections.anonymousRegistryOf(id), address(anon));
        bytes32[] memory l = _leaves();
        bytes32[] memory roots = vm.parseJsonBytes32Array(json, ".roots");
        address[3] memory academics = [a1, a2, a3];
        for (uint256 i = 0; i < 3; ++i) {
            uint256 g = gasleft();
            vm.prank(academics[i]);
            anon.register(id, l[i]);
            if (i == 2) emit log_named_uint("gas per registration", g - gasleft());
            (bytes32 root, uint256 size, uint256 points) = anon.classOf(id, 0);
            assertEq(root, roots[i + 1], "root equals the Rust tree's");
            assertEq(size, i + 1);
            assertEq(points, 250_000);
        }
        vm.prank(s1);
        anon.register(id, l[3]);
        vm.prank(st1);
        anon.register(id, l[4]);
        assertEq(anon.classCount(id), 3);
        (, uint256 students, uint256 studentPoints) = anon.classOf(id, 2);
        assertEq(students, 1);
        assertEq(studentPoints, 75_000);
        EncryptedElection.Election memory e = elections.getElection(id);
        assertEq(e.castPoints, 3 * 250_000 + 100_000 + 75_000);

        bytes memory s = anon.statementOf(id);
        assertEq(s.length, 1 + 36 * 3);
        assertEq(uint8(s[0]), 3);
        (bytes32 r0,,) = anon.classOf(id, 0);
        bytes32 first;
        assembly {
            first := mload(add(s, 33))
        }
        assertEq(first, r0);
        assertEq(uint32(bytes4(abi.encodePacked(s[1 + 96], s[2 + 96], s[3 + 96], s[4 + 96]))), 250_000);

        vm.prank(a1);
        vm.expectRevert(AnonymousBallots.AlreadyRegistered.selector);
        anon.register(id, l[0]);
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(AnonymousBallots.NotEligible.selector);
        anon.register(id, l[0]);
        vm.prank(st2);
        vm.expectRevert(AnonymousBallots.BadLeaf.selector);
        anon.register(id, bytes32(type(uint256).max)); // limbs not below the prime
        vm.warp(e.config.start);
        vm.prank(st2);
        vm.expectRevert(AnonymousBallots.WrongPhase.selector);
        anon.register(id, l[0]);
    }

    function test_the_poseidon2_precompile_builds_the_same_tree() public {
        AnonymousBallots fast = new AnonymousBallots(elections, address(0), address(new MockPoseidon2Precompile()));
        vm.startPrank(admin);
        elections.grantRole(elections.ORGANISER_ROLE(), address(fast));
        elections.grantRole(elections.ANONYMOUS_ROLE(), address(fast));
        vm.stopPrank();
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(KEY),
            start: uint64(vm.getBlockTimestamp() + 1 days),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        uint256 id = fast.createAnonymousElection(c, cands, trustees, "t", "u", new uint32[](0), false);
        bytes32[] memory l = _leaves();
        vm.prank(a1);
        fast.register(id, l[0]);
        vm.prank(a2);
        fast.register(id, l[1]);
        (bytes32 root,,) = fast.classOf(id, 0);
        assertEq(root, vm.parseJsonBytes32Array(json, ".roots")[2]);
    }

    function test_only_organisers_create_and_only_the_registry_marks() public {
        EncryptedElection.Config memory c;
        vm.prank(a1);
        vm.expectRevert(AnonymousBallots.NotOrganiser.selector);
        anon.createAnonymousElection(c, cands, trustees, "", "", new uint32[](0), false);
        uint256 id = _create(uint64(vm.getBlockTimestamp() + 1 days));
        AnonymousBallots other = new AnonymousBallots(elections, address(0), address(0));
        bytes32 role = elections.ANONYMOUS_ROLE();
        vm.prank(admin);
        elections.grantRole(role, address(other));
        vm.prank(a1);
        vm.expectRevert(AnonymousBallots.NotAnonymous.selector);
        other.register(id, _leaves()[0]);
        vm.prank(address(other));
        vm.expectRevert(EncryptedElection.WrongScheme.selector);
        elections.addAnonymousPoints(id, 1, 1);
    }

    // ------------------------------------------------------------------ voting and the result

    function _envelope(bytes memory ciphertext) internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint32(3), uint32(4), "UVB1", uint32(bytes(SCHEME).length), SCHEME, uint32(ciphertext.length), ciphertext
        );
    }

    function _ready() internal returns (uint256 id) {
        id = _create(uint64(vm.getBlockTimestamp() + 1 days));
        _registerAll(id);
        vm.prank(admin);
        elections.storePublicKeyChunk(id, 0, KEY);
        elections.sealPublicKey(id);
        vm.prank(t1);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.prank(t2);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.warp(vm.getBlockTimestamp() + 1 days);
    }

    function _proofFor(uint256 id, bytes32 nullifier, bytes memory ct) internal view returns (bytes memory) {
        address[] memory chunks = elections.publicKeyChunksOf(id);
        bytes memory addrs;
        for (uint256 i = 0; i < chunks.length; ++i) addrs = bytes.concat(addrs, bytes20(chunks[i]));
        bytes memory st = anon.ballotStatementOf(id, nullifier);
        bytes memory input = abi.encodePacked(
            params, uint64(id), nullifier, uint8(chunks.length), addrs, uint16(st.length), st, uint32(ct.length), ct
        );
        return abi.encodePacked(keccak256(input));
    }

    function _cast(uint256 id, bytes32 nullifier, bytes memory ct) internal {
        anon.castAnonymousBallot(id, _envelope(ct), nullifier, _proofFor(id, nullifier, ct));
    }

    function test_ballots_need_a_valid_proof_and_a_revote_replaces() public {
        uint256 id = _ready();
        bytes32 n1 = bytes32(uint256(1));
        vm.prank(makeAddr("relayer"));
        _cast(id, n1, "ballot one");
        assertEq(anon.nullifierCount(id), 1);
        bytes memory wrong = _proofFor(id, n1, "ballot two"); // made for another nullifier
        vm.expectRevert(AnonymousBallots.InvalidProof.selector);
        anon.castAnonymousBallot(id, _envelope("ballot two"), bytes32(uint256(2)), wrong);
        _cast(id, n1, "ballot one again");
        assertEq(anon.nullifierCount(id), 1);
        assertEq(anon.ballotHashOf(id, n1), keccak256(_envelope("ballot one again")));
        // the public-weight path is closed for this election
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.WrongScheme.selector);
        elections.castBallot(id, _envelope("x"), "");
    }

    function test_an_old_ballot_cannot_be_replayed_over_a_revote() public {
        uint256 id = _ready();
        bytes32 n1 = bytes32(uint256(1));
        bytes memory first = _proofFor(id, n1, "ballot one");
        anon.castAnonymousBallot(id, _envelope("ballot one"), n1, first);
        assertEq(uint8(anon.ballotStatementOf(id, n1)[anon.ballotStatementOf(id, n1).length - 1]), 1);
        _cast(id, n1, "ballot two");
        // the first ballot and its proof, copied from the log, were made for an empty count
        vm.expectRevert(AnonymousBallots.InvalidProof.selector);
        anon.castAnonymousBallot(id, _envelope("ballot one"), n1, first);
        assertEq(anon.ballotHashOf(id, n1), keccak256(_envelope("ballot two")));
        assertEq(anon.ballotsCastWith(id, n1), 2);
    }

    function test_fixed_classes_refuse_other_points() public {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(KEY),
            start: uint64(vm.getBlockTimestamp() + 1 days),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        uint32[] memory points = new uint32[](2);
        points[0] = 75_000;
        points[1] = 250_000;
        vm.prank(admin);
        uint256 id = anon.createAnonymousElection(c, cands, trustees, "fixed", "", points, false);
        assertTrue(anon.fixedClasses(id));
        assertEq(anon.classCount(id), 2);
        (bytes32 root, uint256 size, uint256 p0) = anon.classOf(id, 0);
        assertEq(root, Poseidon2Goldilocks.zero(16));
        assertEq(size, 0);
        assertEq(p0, 75_000);
        uint32[] memory twice = new uint32[](2);
        twice[0] = 75_000;
        twice[1] = 75_000;
        vm.prank(admin);
        vm.expectRevert(AnonymousBallots.InvalidConfig.selector);
        anon.createAnonymousElection(c, cands, trustees, "twice", "", twice, false);
        _registerFixed(id);
    }

    function _registerFixed(uint256 id) internal {
        bytes32[] memory leaves = _leaves();
        bool refused;
        bool registered;
        address[5] memory voters = [a1, a2, a3, s1, st1];
        for (uint256 i = 0; i < voters.length; ++i) {
            vm.prank(voters[i]);
            try anon.register(id, leaves[i]) {
                registered = true;
            } catch (bytes memory err) {
                assertEq(bytes4(err), AnonymousBallots.NoClassForPoints.selector);
                refused = true;
            }
        }
        assertTrue(registered && refused, "the 100,000-point class was not declared");
    }

    // ------------------------------------------------------------------ hidden results

    bytes internal constant SUM = "the encrypted sum";
    /// one 32-byte commitment per chunk: two chunks (two candidates and the turnout)
    bytes internal constant COMS = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    function _hidden(bool withVerifier) internal returns (uint256 id) {
        if (!withVerifier) {
            vm.prank(admin);
            schemeId = registry.addScheme("lwe-regev-v1:dev-goldilocks", keccak256("dev"), address(0), "ipfs://dev");
        } else {
            address hv = address(new HiddenTestVerifier(verifier));
            vm.prank(admin);
            schemeId = registry.addScheme("lwe-regev-v1:n4096-goldilocks-hidden", keccak256("hidden"), hv, "");
        }
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(KEY),
            start: uint64(vm.getBlockTimestamp() + 1 days),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        id = anon.createAnonymousElection(c, cands, trustees, "Rector election, hidden result", "", new uint32[](0), true);
        assertTrue(elections.hiddenResultOf(id));
        _registerAll(id);
        uint256[] memory keyIds = new uint256[](2);
        keyIds[1] = 1;
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = keccak256("share t1");
        hashes[1] = keccak256("share t2");
        vm.prank(admin);
        elections.registerKeyShares(id, keyIds, hashes);
        vm.prank(t1);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.prank(t2);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.warp(vm.getBlockTimestamp() + 2 days + 1);
        vm.prank(t1);
        elections.commitEncryptedSum(id, keccak256(SUM));
        vm.prank(t2);
        elections.commitEncryptedSum(id, keccak256(SUM));
    }

    function _commit(uint256 id, address trustee, uint32 keyId, bytes memory share) internal {
        bytes memory proof = abi.encode(id, trustee, keyId, share, SUM, COMS);
        vm.prank(trustee);
        anon.publishHiddenPartial(id, 0, COMS, share, SUM, proof, "sealed openings");
    }

    function test_a_hidden_result_publishes_only_the_outcome() public {
        uint256 id = _hidden(true);
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.ProofRequired.selector);
        elections.publishPartialDecryption(id, "a public partial");
        vm.prank(t1);
        vm.expectRevert(AnonymousBallots.WrongKeyShare.selector);
        anon.publishHiddenPartial(id, 0, COMS, "share t2", SUM, "", "");
        vm.prank(t1);
        vm.expectRevert(AnonymousBallots.InvalidProof.selector);
        anon.publishHiddenPartial(id, 0, COMS, "share t1", SUM, "not the proof", "");
        _commit(id, t1, 0, "share t1");
        bytes memory outcome = hex"000100"; // candidate 1 wins
        vm.expectRevert(AnonymousBallots.PartialsMissing.selector);
        anon.submitHiddenOutcome(id, outcome, SUM, "");
        _commit(id, t2, 1, "share t2");
        (uint256[] memory keyIds, bytes[] memory coms) = anon.hiddenPartialsOf(id);
        assertEq(keyIds.length, 2);
        assertEq(coms[1], COMS);
        vm.prank(t1);
        vm.expectRevert(EncryptedElection.WrongPhase.selector);
        elections.submitResult(id, _totals(1, 2, 3));
        bytes memory statement = anon.outcomeStatementOf(id, outcome);
        // outcome, castPoints, precision, turnoutBps, two partials with their commitments
        assertEq(statement.length, 3 + 8 + 4 + 2 + 1 + 2 * (4 + 64));
        vm.expectRevert(AnonymousBallots.BadOutcome.selector);
        anon.submitHiddenOutcome(id, hex"000200", SUM, ""); // no candidate 2
        vm.expectRevert(AnonymousBallots.InvalidProof.selector);
        anon.submitHiddenOutcome(id, hex"000000", SUM, abi.encode(id, SUM, statement)); // proof of another outcome
        anon.submitHiddenOutcome(id, outcome, SUM, abi.encode(id, SUM, statement)); // anyone may submit a proven one
        EncryptedElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(EncryptedElection.Status.Decided));
        assertEq(e.winner, cands[1]);
        assertEq(elections.totalsOf(id).length, 0, "no totals");
    }

    function test_trustees_who_disagree_leave_a_hidden_result_disputed() public {
        uint256 id = _hidden(false);
        vm.prank(t1);
        anon.publishHiddenPartial(id, 0, COMS, "share t1", SUM, "proof t1", "");
        vm.prank(t2);
        anon.publishHiddenPartial(id, 0, COMS, "share t2", SUM, "proof t2", "");
        vm.prank(t1);
        anon.submitHiddenOutcome(id, hex"000000", SUM, "winner 0");
        vm.prank(t2);
        anon.submitHiddenOutcome(id, hex"000100", SUM, "winner 1");
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Disputed));
    }

    function test_a_hidden_result_needs_a_verifier_that_checks_it() public {
        // the setUp scheme's verifier checks anonymous ballots but not hidden results
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: schemeId,
            publicKeyHash: keccak256(KEY),
            start: uint64(vm.getBlockTimestamp() + 1 days),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000,
            threshold: 0
        });
        vm.prank(admin);
        vm.expectRevert(AnonymousBallots.WrongScheme.selector);
        anon.createAnonymousElection(c, cands, trustees, "hidden", "", new uint32[](0), true);
    }

    function test_without_a_verifier_k_trustees_agree_on_the_outcome() public {
        uint256 id = _hidden(false);
        vm.expectEmit(true, true, false, true);
        emit AnonymousBallots.HiddenPartialProof(id, 0, "share t1", "proof t1");
        vm.prank(t1);
        anon.publishHiddenPartial(id, 0, COMS, "share t1", SUM, "proof t1", "");
        vm.prank(t2);
        anon.publishHiddenPartial(id, 0, COMS, "share t2", SUM, "proof t2", "");
        vm.expectRevert(AnonymousBallots.NotTrustee.selector);
        anon.submitHiddenOutcome(id, hex"010000", SUM, "");
        vm.prank(t1);
        anon.submitHiddenOutcome(id, hex"010000", SUM, "outcome proof"); // low turnout
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Active));
        vm.prank(t1);
        vm.expectRevert(AnonymousBallots.AlreadyPublished.selector);
        anon.submitHiddenOutcome(id, hex"010000", SUM, "");
        vm.prank(t2);
        anon.submitHiddenOutcome(id, hex"010000", SUM, "outcome proof");
        EncryptedElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(EncryptedElection.Status.Failed));
        assertEq(uint8(e.failReason), uint8(EncryptedElection.FailReason.LowTurnout));
    }

    function _decrypt(uint256 id) internal {
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(t1);
        elections.commitEncryptedSum(id, keccak256("sum"));
        vm.prank(t2);
        elections.commitEncryptedSum(id, keccak256("sum"));
        vm.prank(t1);
        elections.publishPartialDecryption(id, "p1");
        vm.prank(t2);
        elections.publishPartialDecryption(id, "p2");
    }

    function _totals(uint256 a, uint256 b, uint256 turnout) internal pure returns (uint256[] memory t) {
        t = new uint256[](3);
        (t[0], t[1], t[2]) = (a, b, turnout);
    }

    function test_result_carries_the_turnout_and_the_quorum_uses_it() public {
        uint256 id = _ready();
        _cast(id, bytes32(uint256(1)), "a");
        _decrypt(id);
        // registered points: 3 x 250,000 + 100,000 + 2 x 75,000 = 1,000,000
        vm.startPrank(t1);
        vm.expectRevert(EncryptedElection.InvalidTotals.selector);
        elections.submitResult(id, _totals(1, 2, 0)); // candidates above the turnout
        vm.expectRevert(EncryptedElection.InvalidTotals.selector);
        elections.submitResult(id, _totals(0, 0, 1_000_001)); // turnout above the registered points
        uint256[] memory two = new uint256[](2);
        vm.expectRevert(EncryptedElection.InvalidTotals.selector);
        elections.submitResult(id, two); // no turnout slot
        elections.submitResult(id, _totals(350_000, 250_000, 675_000));
        vm.stopPrank();
        vm.prank(t2);
        elections.submitResult(id, _totals(350_000, 250_000, 675_000));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Decided));
        assertEq(elections.getElection(id).winner, cands[0]);
    }

    function test_low_turnout_fails() public {
        uint256 id = _ready();
        _cast(id, bytes32(uint256(1)), "a");
        _decrypt(id);
        vm.prank(t1);
        elections.submitResult(id, _totals(250_000, 100_000, 499_999));
        vm.prank(t2);
        elections.submitResult(id, _totals(250_000, 100_000, 499_999));
        assertEq(uint8(elections.getElection(id).status), uint8(EncryptedElection.Status.Failed));
        assertEq(uint8(elections.getElection(id).failReason), uint8(EncryptedElection.FailReason.LowTurnout));
    }

    function test_without_a_verifier_the_proof_goes_to_the_log() public {
        vm.prank(admin);
        schemeId = registry.addScheme("lwe-regev-v1:dev-goldilocks", keccak256("dev"), address(0), "ipfs://dev");
        uint256 id = _create(uint64(vm.getBlockTimestamp() + 1 days));
        _registerAll(id);
        vm.prank(t1);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.prank(t2);
        elections.confirmPublicKey(id, keccak256(KEY));
        vm.warp(vm.getBlockTimestamp() + 1 days);
        bytes memory ballot = abi.encodePacked(
            uint32(3), uint32(4), "UVB1", uint32(27), "lwe-regev-v1:dev-goldilocks", uint32(1), "c"
        );
        vm.expectEmit(true, true, false, true);
        emit AnonymousBallots.AnonymousBallotProof(id, bytes32(uint256(7)), keccak256(ballot), "the proof");
        anon.castAnonymousBallot(id, ballot, bytes32(uint256(7)), "the proof");
    }
}
