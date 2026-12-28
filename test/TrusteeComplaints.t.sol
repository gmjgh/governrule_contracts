// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {EncryptedElection} from "../contracts/elections/EncryptedElection.sol";
import {TrusteeComplaints} from "../contracts/elections/TrusteeComplaints.sol";
import {CryptoSchemeRegistry} from "../contracts/crypto/CryptoSchemeRegistry.sol";
import {StarkBallotVerifier} from "../contracts/crypto/StarkBallotVerifier.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";

/// Stands in for the dealing-judge precompile: parses the whole input as the Rust judge does and returns the last
/// byte of the revealed seed as the verdict, so a test chooses the verdict and checks what the contract passes.
contract MockDealingJudge {
    fallback(bytes calldata input) external returns (bytes memory) {
        uint256 off = 48 + 8;
        require(address(bytes20(input[off:off + 20])) != address(0), "contract");
        off += 20 + 32;
        uint256 count;
        uint8 verdict = uint8(input[off + 4 + 63]);
        off += 4 + 64 + 1184;
        uint256 len = uint32(bytes4(input[off:off + 4]));
        off += 4 + len;
        count = uint8(input[off]);
        off += 1;
        for (uint256 i = 0; i < count; ++i) {
            off += 4;
            off += 4 + uint32(bytes4(input[off:off + 4]));
        }
        require(off == input.length, "layout");
        return abi.encode(uint256(verdict));
    }
}

contract TrusteeComplaintsTest is UniversityFixture {
    EncryptedElection internal elections;
    CryptoSchemeRegistry internal registry;
    TrusteeComplaints internal court;
    bytes32 internal schemeId;
    bytes32 internal judgedScheme;
    address internal t1 = makeAddr("trustee-commission");
    address internal t2 = makeAddr("trustee-students");
    address internal t3 = makeAddr("trustee-union");
    address[] internal cands;
    address[] internal trustees;
    bytes internal ek = new bytes(1184);
    bytes internal constant PARAMS = hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    function setUp() public {
        _deployOrg();
        registry = CryptoSchemeRegistry(
            _proxy(address(new CryptoSchemeRegistry()), abi.encodeCall(CryptoSchemeRegistry.initialize, (admin)))
        );
        elections = EncryptedElection(
            _proxy(address(new EncryptedElection(address(0))), abi.encodeCall(EncryptedElection.initialize, (admin, registry)))
        );
        court = new TrusteeComplaints(elections, address(0));
        vm.etch(address(0xBA13), address(new MockDealingJudge()).code);
        vm.startPrank(admin);
        elections.grantRole(elections.COMPLAINTS_ROLE(), address(court));
        schemeId = registry.addScheme("lwe-regev-v1:n4096-q100", keccak256("p1"), address(0), "spec");
        judgedScheme = registry.addScheme(
            "lwe-regev-v1:n4096-goldilocks", keccak256("p2"), address(new StarkBallotVerifier(PARAMS, address(0))), "spec"
        );
        vm.stopPrank();
        cands.push(makeAddr("candidate0"));
        cands.push(makeAddr("candidate1"));
        trustees.push(t1);
        trustees.push(t2);
        trustees.push(t3);
        for (uint256 i = 0; i < ek.length; ++i) ek[i] = bytes1(uint8(i));
    }

    /// 2 of 3 trustees: sets {0,1} = 3 and {0,2} = 5 dealt by trustee 0, {1,2} = 6 by trustee 1. Trustee 0 posts
    /// its bundle for set {0,1} to trustee 1.
    function _setUp(bytes32 scheme, uint8 threshold) internal returns (uint256 id) {
        EncryptedElection.Config memory c = EncryptedElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            schemeId: scheme,
            publicKeyHash: keccak256("joint public key"),
            start: uint64(vm.getBlockTimestamp() + 1 days),
            votingDuration: 1 days,
            decryptionDuration: 2 days,
            turnoutBps: 0,
            precision: 1_000_000,
            threshold: threshold
        });
        vm.prank(admin);
        id = elections.createElection(c, cands, trustees, "2 of 3", "");
        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(trustees[i]);
            elections.registerChannelKey(id, ek);
        }
        vm.prank(t1);
        elections.postKeyBundle(id, 1, "sealed for t2");
        uint256 sets = elections.setCountOf(id);
        uint256[] memory ids = new uint256[](sets);
        bytes32[] memory hashes = new bytes32[](sets);
        if (threshold == 2) {
            (ids[0], ids[1], ids[2]) = (3, 5, 6);
        } else {
            (ids[0], ids[1], ids[2]) = (0, 1, 2);
        }
        for (uint256 i = 0; i < sets; ++i) hashes[i] = keccak256(abi.encodePacked("public share ", ids[i]));
        vm.prank(admin);
        elections.registerKeyShares(id, ids, hashes);
    }

    function _seed(uint8 verdict) internal pure returns (bytes memory s) {
        s = new bytes(64);
        s[63] = bytes1(verdict);
    }

    function _shares(uint256 mask) internal pure returns (uint256[] memory masks, bytes[] memory shares) {
        masks = new uint256[](1);
        shares = new bytes[](1);
        masks[0] = mask;
        shares[0] = abi.encodePacked("public share ", mask);
    }

    function _complain(uint256 id, uint8 verdict) internal returns (uint8) {
        (uint256[] memory masks, bytes[] memory shares) = _shares(3);
        vm.prank(t2);
        return court.complainAboutDealer(id, 0, ek, _seed(verdict), "sealed for t2", masks, shares);
    }

    function _status(uint256 id) internal view returns (EncryptedElection.Status, EncryptedElection.FailReason) {
        EncryptedElection.Election memory e = elections.getElection(id);
        return (e.status, e.failReason);
    }

    function test_theJudgeNamesABadDealer() public {
        uint256 id = _setUp(judgedScheme, 2);
        (uint256[] memory masks, bytes[] memory shares) = _shares(3);
        vm.expectEmit(true, true, true, true, address(court));
        emit TrusteeComplaints.DealingComplaint(id, 0, 1, _seed(1), masks, shares, 1);
        assertEq(_complain(id, 1), 1);
        (EncryptedElection.Status s, EncryptedElection.FailReason r) = _status(id);
        assertEq(uint8(s), uint8(EncryptedElection.Status.Failed));
        assertEq(uint8(r), uint8(EncryptedElection.FailReason.BadDealer));
        assertEq(elections.faultyTrusteeOf(id), t1);
        // the setup is over: nobody can confirm the key or complain again
        vm.prank(t3);
        vm.expectRevert(EncryptedElection.NotActive.selector);
        elections.confirmPublicKey(id, keccak256("joint public key"));
        vm.prank(t2);
        vm.expectRevert(TrusteeComplaints.NotActive.selector);
        court.complainAboutDealer(id, 0, ek, _seed(1), "sealed for t2", masks, shares);
    }

    function test_theJudgeNamesAFalseComplainer() public {
        uint256 id = _setUp(judgedScheme, 2);
        assertEq(_complain(id, 2), 2);
        (, EncryptedElection.FailReason r) = _status(id);
        assertEq(uint8(r), uint8(EncryptedElection.FailReason.FalseComplaint));
        assertEq(elections.faultyTrusteeOf(id), t2);
    }

    function test_aComplaintTheJudgeCannotJudgeIsRefused() public {
        uint256 id = _setUp(judgedScheme, 2);
        (uint256[] memory masks, bytes[] memory shares) = _shares(3);
        vm.prank(t2);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, _seed(0), "sealed for t2", masks, shares);
        (EncryptedElection.Status s,) = _status(id);
        assertEq(uint8(s), uint8(EncryptedElection.Status.Active));
    }

    function test_withoutAJudgeTheSetupEndsAsDisputed() public {
        uint256 id = _setUp(schemeId, 2);
        assertEq(_complain(id, 1), 0); // the seed's verdict byte is never read
        (EncryptedElection.Status s, EncryptedElection.FailReason r) = _status(id);
        assertEq(uint8(s), uint8(EncryptedElection.Status.Failed));
        assertEq(uint8(r), uint8(EncryptedElection.FailReason.DealingDisputed));
        assertEq(elections.faultyTrusteeOf(id), address(0));
    }

    function test_theEvidenceMustBeWhatIsRegistered() public {
        uint256 id = _setUp(judgedScheme, 2);
        (uint256[] memory masks, bytes[] memory shares) = _shares(3);
        bytes memory seed = _seed(1);
        vm.startPrank(t2);
        bytes memory otherKey = new bytes(1184);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, otherKey, seed, "sealed for t2", masks, shares);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, new bytes(32), "sealed for t2", masks, shares);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, seed, "another bundle", masks, shares);
        shares[0] = "another public share";
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, seed, "sealed for t2", masks, shares);
        (masks, shares) = _shares(5); // a set t2 is not in
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, seed, "sealed for t2", masks, shares);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, seed, "sealed for t2", new uint256[](0), new bytes[](0));
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector); // t3 deals nothing to t2
        court.complainAboutDealer(id, 2, ek, seed, "sealed for t2", masks, shares);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector); // t2 posted nothing to itself
        court.complainAboutDealer(id, 1, ek, seed, "sealed for t2", masks, shares);
        vm.stopPrank();
        (masks, shares) = _shares(3);
        vm.prank(a1);
        vm.expectRevert(TrusteeComplaints.NotTrustee.selector);
        court.complainAboutDealer(id, 0, ek, seed, "sealed for t2", masks, shares);
    }

    function test_noComplaintAfterTheComplainerConfirmedTheKey() public {
        uint256 id = _setUp(judgedScheme, 2);
        vm.prank(t2);
        elections.confirmPublicKey(id, keccak256("joint public key"));
        (uint256[] memory masks, bytes[] memory shares) = _shares(3);
        vm.prank(t2);
        vm.expectRevert(TrusteeComplaints.WrongPhase.selector);
        court.complainAboutDealer(id, 0, ek, _seed(1), "sealed for t2", masks, shares);
        // others who have not confirmed may still complain, until everyone has
        vm.prank(t1);
        elections.confirmPublicKey(id, keccak256("joint public key"));
        vm.prank(t3);
        elections.confirmPublicKey(id, keccak256("joint public key"));
        vm.prank(address(court));
        vm.expectRevert(EncryptedElection.WrongPhase.selector);
        elections.failSetup(id, t1, EncryptedElection.FailReason.BadDealer);
    }

    function test_noComplaintsWhenEveryTrusteeMakesItsOwnKey() public {
        uint256 id = _setUp(judgedScheme, 0);
        (uint256[] memory masks, bytes[] memory shares) = _shares(0);
        vm.prank(t2);
        vm.expectRevert(TrusteeComplaints.BadComplaint.selector);
        court.complainAboutDealer(id, 0, ek, _seed(1), "sealed for t2", masks, shares);
    }

    function test_onlyTheComplaintsContractEndsASetup() public {
        uint256 id = _setUp(judgedScheme, 2);
        vm.prank(admin);
        vm.expectRevert();
        elections.failSetup(id, t1, EncryptedElection.FailReason.BadDealer);
        vm.prank(address(court));
        vm.expectRevert(EncryptedElection.InvalidConfig.selector);
        elections.failSetup(id, t1, EncryptedElection.FailReason.LowTurnout);
    }
}
