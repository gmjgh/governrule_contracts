// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {MultiRoundElection} from "../contracts/elections/MultiRoundElection.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";

contract MultiRoundElectionTest is UniversityFixture {
    MultiRoundElection internal elections;
    address[] internal cands;

    function setUp() public {
        _deployOrg();
        elections = MultiRoundElection(
            _proxy(address(new MultiRoundElection(address(0))), abi.encodeCall(MultiRoundElection.initialize, (admin)))
        );
        cands.push(makeAddr("candidate0"));
        cands.push(makeAddr("candidate1"));
        cands.push(makeAddr("candidate2"));
    }

    function _create(MultiRoundElection.Mode mode) internal returns (uint256 id) {
        MultiRoundElection.Config memory c = MultiRoundElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            mode: mode,
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            revealDuration: mode == MultiRoundElection.Mode.CommitReveal ? 1 days : 0,
            runoffDelay: 7 days,
            turnoutBps: 5000,
            round1Bps: 5000,
            runoffBps: 5000
        });
        vm.prank(admin);
        id = elections.createElection(c, cands, "Rector election");
    }

    function _vote(uint256 id, address who, uint256 candidate) internal {
        vm.prank(who);
        elections.vote(id, candidate);
    }

    function test_winsInRoundOneWithMajorityOfEligible() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0);
        _vote(id, a2, 0);
        _vote(id, a3, 0);
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);
        MultiRoundElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(MultiRoundElection.Status.Decided));
        assertEq(e.winner, cands[0]);
    }

    function test_runoffBetweenTopTwo() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0); // 2500
        _vote(id, a2, 0); // 2500 -> exactly 50% of eligible, not more
        _vote(id, a3, 1); // 2500
        _vote(id, s1, 2); // 1000
        _vote(id, st1, 1); // 750
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);

        MultiRoundElection.Election memory e = elections.getElection(id);
        assertEq(e.round, 2);
        uint256[2] memory pair = elections.getRunoffCandidates(id);
        assertEq(pair[0], 0);
        assertEq(pair[1], 1);

        vm.prank(a1);
        vm.expectRevert(MultiRoundElection.WrongPhase.selector);
        elections.vote(id, 0);

        vm.warp(e.roundStart);
        vm.prank(s1);
        vm.expectRevert(MultiRoundElection.InvalidCandidate.selector);
        elections.vote(id, 2);

        _vote(id, a1, 0); // 2500
        _vote(id, a3, 1); // 2500
        _vote(id, s1, 1); // 1000
        _vote(id, st1, 1); // 750
        _vote(id, st2, 1); // 750 -> 5000 of 7500 cast
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);
        e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(MultiRoundElection.Status.Decided));
        assertEq(e.winner, cands[1]);
    }

    function test_lowTurnoutFails() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0);
        _vote(id, st1, 0); // 3250 of 10000
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);
        MultiRoundElection.Election memory e = elections.getElection(id);
        assertEq(uint8(e.status), uint8(MultiRoundElection.Status.Failed));
        assertEq(uint8(e.failReason), uint8(MultiRoundElection.FailReason.LowTurnout));
    }

    function test_tieForSecondPlaceFails() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0);
        _vote(id, a2, 1);
        _vote(id, a3, 2);
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);
        assertEq(uint8(elections.getElection(id).failReason), uint8(MultiRoundElection.FailReason.TieForRunoff));
    }

    // Review 5: the tie for second place is found whatever the order of the candidates (5, 5, 7 used to drop one).
    function test_tieForSecondPlaceFoundInAnyOrder() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0); // 2500
        _vote(id, a2, 1); // 2500
        _vote(id, a3, 2); // 2500
        _vote(id, s1, 2); // 1000 -> candidate 2 leads with 3500, 0 and 1 tie for second
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        elections.finalizeRound(id);
        assertEq(uint8(elections.getElection(id).failReason), uint8(MultiRoundElection.FailReason.TieForRunoff));
    }

    // Review 5: a late close of round one does not shorten the runoff's delay.
    function test_runoffDelayCountsFromTheClose() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        _vote(id, a1, 0);
        _vote(id, a2, 0);
        _vote(id, a3, 1);
        _vote(id, s1, 2);
        vm.warp(vm.getBlockTimestamp() + 1 days + 6 days); // closed six days late
        elections.finalizeRound(id);
        assertEq(elections.getElection(id).roundStart, vm.getBlockTimestamp() + 7 days);
    }

    function test_duplicateCandidatesRefused() public {
        cands[2] = cands[0];
        MultiRoundElection.Config memory c = MultiRoundElection.Config({
            electorate: IHierarchyTokenStructureSnapshots(address(org)),
            contextId: UNIVERSITY,
            mode: MultiRoundElection.Mode.Open,
            start: uint64(vm.getBlockTimestamp()),
            votingDuration: 1 days,
            revealDuration: 0,
            runoffDelay: 7 days,
            turnoutBps: 5000,
            round1Bps: 5000,
            runoffBps: 5000
        });
        vm.prank(admin);
        vm.expectRevert(MultiRoundElection.InvalidConfig.selector);
        elections.createElection(c, cands, "x");
    }

    function test_rejectsOutsidersAndDoubleVotes() public {
        uint256 id = _create(MultiRoundElection.Mode.Open);
        vm.prank(makeAddr("outsider"));
        vm.expectRevert(MultiRoundElection.NotEligible.selector);
        elections.vote(id, 0);
        _vote(id, a1, 0);
        vm.prank(a1);
        vm.expectRevert(MultiRoundElection.AlreadyParticipated.selector);
        elections.vote(id, 1);
    }

    function test_commitReveal() public {
        uint256 id = _create(MultiRoundElection.Mode.CommitReveal);
        address[3] memory voters = [a1, a2, a3];
        for (uint256 i = 0; i < 3; ++i) {
            bytes32 salt = keccak256(abi.encode(i));
            bytes32 commitment = elections.commitmentOf(id, 1, voters[i], 1, salt);
            vm.prank(voters[i]);
            elections.commit(id, commitment);
        }
        assertEq(elections.tally(id, 1, 1), 0);

        vm.prank(a1);
        vm.expectRevert(MultiRoundElection.WrongPhase.selector);
        elections.reveal(id, 1, keccak256(abi.encode(uint256(0))));

        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(a1);
        vm.expectRevert(MultiRoundElection.BadReveal.selector);
        elections.reveal(id, 2, keccak256(abi.encode(uint256(0))));

        for (uint256 i = 0; i < 3; ++i) {
            vm.prank(voters[i]);
            elections.reveal(id, 1, keccak256(abi.encode(i)));
        }
        vm.warp(vm.getBlockTimestamp() + 1 days);
        elections.finalizeRound(id);
        assertEq(elections.getElection(id).winner, cands[1]);
        assertEq(elections.tally(id, 1, 1), 7500e18);
    }

    function test_onlyOrganiserCreates() public {
        MultiRoundElection.Config memory c;
        vm.expectRevert();
        elections.createElection(c, cands, "x");
    }
}
