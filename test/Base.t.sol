// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

abstract contract UniversityFixture is Test {
    uint8 internal constant ACADEMIC = 1;
    uint8 internal constant STAFF = 2;
    uint8 internal constant STUDENT = 3;
    bytes32 internal constant UNIVERSITY = keccak256("UNIVERSITY");
    bytes32 internal constant COUNCIL = keccak256("ACADEMIC_COUNCIL");

    address internal admin = makeAddr("admin");
    OrgStructure internal org;

    address internal a1 = makeAddr("academic1");
    address internal a2 = makeAddr("academic2");
    address internal a3 = makeAddr("academic3");
    address internal s1 = makeAddr("staff1");
    address internal st1 = makeAddr("student1");
    address internal st2 = makeAddr("student2");

    function _deployOrg() internal {
        org = OrgStructure(_proxy(address(new OrgStructure()), abi.encodeCall(OrgStructure.initialize, (admin))));
        vm.startPrank(admin);
        org.addUnit(UNIVERSITY, bytes32(0), 0, "University", "");
        org.addUnit(COUNCIL, UNIVERSITY, 1, "Academic council", "");
        org.setMember(UNIVERSITY, a1, ACADEMIC);
        org.setMember(UNIVERSITY, a2, ACADEMIC);
        org.setMember(UNIVERSITY, a3, ACADEMIC);
        org.setMember(UNIVERSITY, s1, STAFF);
        org.setMember(UNIVERSITY, st1, STUDENT);
        org.setMember(UNIVERSITY, st2, STUDENT);
        org.setGroupQuotas(UNIVERSITY, true, _quotas(7500, 1000, 1500));
        vm.stopPrank();
        vm.roll(vm.getBlockNumber() + 1);
    }

    function _proxy(address implementation, bytes memory init) internal returns (address) {
        return address(new ERC1967Proxy(implementation, init));
    }

    function _quotas(uint16 academic, uint16 staff, uint16 students) internal pure returns (uint16[] memory q) {
        q = new uint16[](8);
        q[ACADEMIC] = academic;
        q[STAFF] = staff;
        q[STUDENT] = students;
    }
}
