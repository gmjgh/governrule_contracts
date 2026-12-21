// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {OrgStructure} from "../../structure/OrgStructure.sol";
import {MandateRegistry} from "../../modules/MandateRegistry.sol";

/// @title UniversityModel
/// @notice Reference configuration of a typical multi-institute technical university for OrgStructure.
/// Generalised from a public university structure and statute; it names no specific institution.
/// Quotas follow the common statute rule for rector elections and the labour collective conference:
/// at least 75% academic staff, up to 10% other staff, at least 15% students.
library UniversityModel {
    // Unit kinds
    uint8 internal constant KIND_UNIVERSITY = 1;
    uint8 internal constant KIND_INSTITUTE = 2;
    uint8 internal constant KIND_FACULTY = 3;
    uint8 internal constant KIND_DEPARTMENT = 4;
    uint8 internal constant KIND_COLLEGE = 5;
    uint8 internal constant KIND_RESEARCH = 6;
    uint8 internal constant KIND_COUNCIL = 7;
    uint8 internal constant KIND_CONFERENCE = 8;
    uint8 internal constant KIND_BOARD = 9;
    uint8 internal constant KIND_STUDENT_BODY = 10;

    // Membership groups
    uint8 internal constant ACADEMIC_STAFF = 1;
    uint8 internal constant OTHER_STAFF = 2;
    uint8 internal constant STUDENT = 3;
    uint8 internal constant DOCTORAL = 4;
    uint8 internal constant EXTERNAL = 5;

    // Units
    bytes32 internal constant UNIVERSITY = keccak256("unit.university");
    bytes32 internal constant ACADEMIC_COUNCIL = keccak256("unit.academic-council");
    bytes32 internal constant CONFERENCE = keccak256("unit.labour-collective-conference");
    bytes32 internal constant SUPERVISORY_BOARD = keccak256("unit.supervisory-board");
    bytes32 internal constant STUDENT_PARLIAMENT = keccak256("unit.student-parliament");

    // Actions
    bytes32 internal constant APPROVE_REGULATION = keccak256("action.approve-regulation");
    bytes32 internal constant APPROVE_BUDGET = keccak256("action.approve-budget");
    bytes32 internal constant RECALL_RECTOR = keccak256("action.recall-rector");
    bytes32 internal constant APPROVE_DIRECTOR = keccak256("action.approve-director");

    // Offices
    bytes32 internal constant OFFICE_RECTOR = keccak256("office.rector");
    bytes32 internal constant OFFICE_DIRECTOR = keccak256("office.director");
    bytes32 internal constant OFFICE_COUNCIL_CHAIR = keccak256("office.council-chair");
    bytes32 internal constant OFFICE_STUDENT_HEAD = keccak256("office.student-parliament-head");

    // Record types
    bytes32 internal constant RECORD_REGULATION = keccak256("record.regulation");
    bytes32 internal constant RECORD_ORDER = keccak256("record.order");
    bytes32 internal constant RECORD_MINUTES = keccak256("record.minutes");
    bytes32 internal constant RECORD_DIPLOMA = keccak256("record.diploma");
    bytes32 internal constant RECORD_ELECTION_RESULT = keccak256("record.election-result");

    /// @notice Typical statute limits: rector 5-year terms, at most 2; student head 1-year terms, at most 2.
    function configureMandates(MandateRegistry mandates) internal {
        mandates.setOfficeRules(
            UNIVERSITY, OFFICE_RECTOR, MandateRegistry.OfficeRules({maxTermSeconds: 5 * 365 days + 2 days, maxTerms: 2, singleHolder: true})
        );
        mandates.setOfficeRules(
            STUDENT_PARLIAMENT,
            OFFICE_STUDENT_HEAD,
            MandateRegistry.OfficeRules({maxTermSeconds: 366 days, maxTerms: 2, singleHolder: true})
        );
        mandates.setOfficeRules(
            ACADEMIC_COUNCIL, OFFICE_COUNCIL_CHAIR, MandateRegistry.OfficeRules({maxTermSeconds: 5 * 365 days + 2 days, maxTerms: 0, singleHolder: true})
        );
    }

    function configure(OrgStructure org) internal {
        org.setKindName(KIND_UNIVERSITY, "University");
        org.setKindName(KIND_INSTITUTE, "Institute");
        org.setKindName(KIND_FACULTY, "Faculty");
        org.setKindName(KIND_DEPARTMENT, "Department");
        org.setKindName(KIND_COLLEGE, "Professional college");
        org.setKindName(KIND_RESEARCH, "Research unit");
        org.setKindName(KIND_COUNCIL, "Academic council");
        org.setKindName(KIND_CONFERENCE, "Labour collective conference");
        org.setKindName(KIND_BOARD, "Supervisory board");
        org.setKindName(KIND_STUDENT_BODY, "Student self-government");

        org.setGroupName(ACADEMIC_STAFF, "Academic staff");
        org.setGroupName(OTHER_STAFF, "Other staff");
        org.setGroupName(STUDENT, "Student");
        org.setGroupName(DOCTORAL, "Doctoral candidate");
        org.setGroupName(EXTERNAL, "External member");

        org.addUnit(UNIVERSITY, bytes32(0), KIND_UNIVERSITY, "University", "");
        org.addUnit(ACADEMIC_COUNCIL, UNIVERSITY, KIND_COUNCIL, "Academic council", "");
        org.addUnit(CONFERENCE, UNIVERSITY, KIND_CONFERENCE, "Labour collective conference", "");
        org.addUnit(SUPERVISORY_BOARD, UNIVERSITY, KIND_BOARD, "Supervisory board", "");
        org.addUnit(STUDENT_PARLIAMENT, UNIVERSITY, KIND_STUDENT_BODY, "Student parliament", "");

        string[11] memory divisions = [
            "Institute of Energy Engineering",
            "Institute of Mechanical Engineering and Robotics",
            "Faculty of Automation and Power Engineering",
            "Faculty of Natural Sciences",
            "Institute of Economics and Management",
            "Institute of Architecture and Construction",
            "Faculty of Information Technologies",
            "Institute of Humanities and Public Administration",
            "Institute of Postgraduate Education",
            "Institute of Distance and Dual Education",
            "Research Institute of Energy and Ecology"
        ];
        for (uint256 i = 0; i < divisions.length; ++i) {
            bytes32 id = keccak256(abi.encode("unit.division", i));
            uint8 kind = i == 10 ? KIND_RESEARCH : (_startsWithFaculty(divisions[i]) ? KIND_FACULTY : KIND_INSTITUTE);
            org.addUnit(id, UNIVERSITY, kind, divisions[i], "");
            org.addUnit(keccak256(abi.encode("unit.division.council", i)), id, KIND_COUNCIL, "Institute academic council", "");
            org.addUnit(keccak256(abi.encode("unit.division.conference", i)), id, KIND_CONFERENCE, "Institute labour conference", "");
        }
        org.addUnit(keccak256("unit.college"), UNIVERSITY, KIND_COLLEGE, "Professional college", "");

        uint16[] memory quotas = new uint16[](8);
        quotas[ACADEMIC_STAFF] = 7500;
        quotas[OTHER_STAFF] = 1000;
        quotas[STUDENT] = 1500;
        org.setGroupQuotas(UNIVERSITY, true, quotas);
    }

    function _startsWithFaculty(string memory name) private pure returns (bool) {
        bytes memory b = bytes(name);
        return b.length > 7 && b[0] == "F" && b[1] == "a" && b[2] == "c";
    }
}
