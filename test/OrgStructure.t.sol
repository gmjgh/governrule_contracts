// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";

contract OrgStructureTest is UniversityFixture {
    function setUp() public {
        _deployOrg();
    }

    function test_quotaWeightsSplitEachGroupShare() public view {
        uint256 b = vm.getBlockNumber() - 1;
        assertEq(org.memberVotingWeightAt(a1, UNIVERSITY, b), 2500e18);
        assertEq(org.memberVotingWeightAt(s1, UNIVERSITY, b), 1000e18);
        assertEq(org.memberVotingWeightAt(st1, UNIVERSITY, b), 750e18);
        assertEq(org.totalVotingWeightAt(UNIVERSITY, b), 10_000e18);
        assertEq(org.memberCount(UNIVERSITY), 6);
    }

    function test_snapshotKeepsHistory() public {
        uint256 before = vm.getBlockNumber() - 1;
        vm.prank(admin);
        org.setMember(UNIVERSITY, a1, 0);
        vm.roll(vm.getBlockNumber() + 1);
        assertTrue(org.hasMemberAt(a1, UNIVERSITY, before));
        assertFalse(org.hasMemberAt(a1, UNIVERSITY, vm.getBlockNumber() - 1));
        // The two remaining academics now share 75%.
        assertEq(org.memberVotingWeightAt(a2, UNIVERSITY, vm.getBlockNumber() - 1), 3750e18);
        assertEq(org.memberVotingWeightAt(a2, UNIVERSITY, before), 2500e18);
    }

    function test_quotasMustAddUp() public {
        vm.prank(admin);
        vm.expectRevert(OrgStructure.InvalidQuotas.selector);
        org.setGroupQuotas(UNIVERSITY, true, _quotas(7500, 1000, 1000));
    }

    function test_onlyRegistrarEnrols() public {
        vm.expectRevert();
        org.setMember(UNIVERSITY, makeAddr("x"), STUDENT);
    }

    function test_membersPaging() public view {
        (address[] memory accounts, uint8[] memory groups) = org.membersOf(UNIVERSITY, 3, 10);
        assertEq(accounts.length, 3);
        assertEq(accounts[0], s1);
        assertEq(groups[0], STAFF);
        bytes32[] memory kids = org.childrenOf(UNIVERSITY);
        assertEq(kids[0], COUNCIL);
    }

    function test_unweightedUnitCountsHeads() public {
        vm.startPrank(admin);
        org.setMember(COUNCIL, a1, ACADEMIC);
        org.setMember(COUNCIL, st1, STUDENT);
        vm.stopPrank();
        vm.roll(vm.getBlockNumber() + 1);
        assertEq(org.memberVotingWeightAt(st1, COUNCIL, vm.getBlockNumber() - 1), 1);
        assertEq(org.totalVotingWeightAt(COUNCIL, vm.getBlockNumber() - 1), 2);
    }
}
