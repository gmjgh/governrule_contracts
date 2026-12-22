// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {EncryptedElection} from "../contracts/elections/EncryptedElection.sol";
import {CryptoSchemeRegistry} from "../contracts/crypto/CryptoSchemeRegistry.sol";
import {IBallotVerifier} from "../contracts/crypto/IBallotVerifier.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";

contract RejectAllVerifier is IBallotVerifier {
    function verifyBallot(uint256, address, bytes32, bytes calldata proof) external pure returns (bool) {
        return proof.length == 1 && proof[0] == 0x01; // accepts only the magic test proof
    }
}

contract EncryptedElectionTest is UniversityFixture {
    string internal constant SCHEME = "lwe-regev-v1:n4096-q100";
    string internal constant HYBRID = "hybrid(lwe-regev-v1:n4096-q100+lwe-regev-v1:n2048-q54)";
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
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: id,
            publicKeyHash: keccak256("joint public key"),
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 5000,
            precision: 1_000_000
        });
        vm.prank(admin);
        electionId = elections.createElection(c, cands, trustees, "Rector election", "ipfs://joint-key");
    }

    function _vote(uint256 electionId, address who, bytes memory ct) internal {
        vm.prank(who);
        elections.castBallot(electionId, _envelope(SCHEME, ct), "");
    }

    function _closeAndPublishPartials(uint256 electionId) internal {
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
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
        _create(schemeId);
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

    function test_schemeVerifierChecksProofs() public {
        RejectAllVerifier v = new RejectAllVerifier();
        vm.prank(admin);
        registry.setVerifier(schemeId, address(v));
        uint256 id = _create(schemeId);
        vm.prank(a1);
        vm.expectRevert(EncryptedElection.InvalidProof.selector);
        elections.castBallot(id, _envelope(SCHEME, "x"), hex"00");
        vm.prank(a1);
        elections.castBallot(id, _envelope(SCHEME, "x"), hex"01");
        assertEq(elections.voterCount(id), 1);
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
}
