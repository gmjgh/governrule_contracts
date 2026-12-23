// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {ModuleRegistry} from "../contracts/core/ModuleRegistry.sol";
import {RecordRegistry} from "../contracts/modules/RecordRegistry.sol";
import {MandateRegistry} from "../contracts/modules/MandateRegistry.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {TokenStructureVotingRules} from "../contracts/rules/TokenStructureVotingRules.sol";
import {IHierarchyVotingRules} from "../contracts/interfaces/IHierarchyVotingRules.sol";
import {IHierarchyTokenStructure} from "../contracts/interfaces/IHierarchyTokenStructure.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @dev A trivial new version used to prove upgrades work and keep state.
contract OrgStructureV2 is OrgStructure {
    function version() external pure returns (string memory) {
        return "2";
    }
}

contract ModulesTest is UniversityFixture {
    bytes32 internal constant REGULATION = keccak256("record.regulation");
    bytes32 internal constant ISSUE_REGULATION = keccak256("action.issue-regulation");
    bytes32 internal constant RECTOR = keccak256("office.rector");

    ModuleRegistry internal modules;
    RecordRegistry internal records;
    MandateRegistry internal mandates;
    HierarchyVoting internal voting;
    TokenStructureVotingRules internal rules;

    function setUp() public {
        _deployOrg();
        modules = ModuleRegistry(_proxy(address(new ModuleRegistry()), abi.encodeCall(ModuleRegistry.initialize, (admin))));
        records = RecordRegistry(_proxy(address(new RecordRegistry()), abi.encodeCall(RecordRegistry.initialize, (admin))));
        mandates =
            MandateRegistry(_proxy(address(new MandateRegistry()), abi.encodeCall(MandateRegistry.initialize, (admin))));
        voting = HierarchyVoting(
            payable(_proxy(address(new HierarchyVoting(address(0))), abi.encodeCall(HierarchyVoting.initialize, (admin))))
        );
        rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        vm.prank(admin);
        voting.setRulesApproved(address(org), address(rules), true);
    }

    // ------------------------------------------------------------------ module registry

    function test_moduleRegistryVersionsModules() public {
        vm.startPrank(admin);
        modules.setModule(keccak256("records"), address(records), "records", "ipfs://abi");
        modules.setModule(keccak256("records"), address(mandates), "records", "ipfs://abi2");
        vm.stopPrank();
        assertEq(modules.moduleAddress(keccak256("records")), address(mandates));
        assertEq(modules.getModule(keccak256("records")).version, 2);
        assertEq(modules.moduleIds().length, 1);
    }

    // ------------------------------------------------------------------ records

    function test_recordsAreAppendOnly() public {
        address secretary = makeAddr("secretary");
        address rector = makeAddr("rector");
        vm.startPrank(admin);
        records.grantRole(records.issuerRole(REGULATION), secretary);
        records.grantRole(records.issuerRole(REGULATION), rector);
        vm.stopPrank();

        vm.prank(makeAddr("stranger"));
        vm.expectRevert();
        records.issue(REGULATION, UNIVERSITY, keccak256("doc"), "ipfs://doc", 0, 0);

        vm.prank(secretary);
        uint256 id = records.issue(REGULATION, UNIVERSITY, keccak256("doc v1"), "ipfs://v1", 0, 0);
        vm.prank(rector);
        records.sign(id);
        vm.prank(secretary);
        uint256 fix = records.issue(REGULATION, UNIVERSITY, keccak256("doc v2"), "ipfs://v2", id, 0);
        vm.prank(rector);
        records.revoke(id, keccak256("replaced"));

        RecordRegistry.Record memory original = records.getRecord(id);
        assertTrue(original.revoked);
        assertEq(original.contentHash, keccak256("doc v1"));
        assertEq(records.getRecord(fix).amends, id);
        assertEq(records.signersOf(id)[0], rector);
        assertEq(records.recordsByHash(keccak256("doc v2"))[0], fix);
        assertEq(records.recordsOf(REGULATION, UNIVERSITY).length, 2);
    }

    // ------------------------------------------------------------------ mandates

    function test_mandatesEnforceTermsAndLimits() public {
        address rector = makeAddr("rector");
        uint64 t0 = uint64(vm.getBlockTimestamp());
        vm.startPrank(admin);
        mandates.setOfficeRules(
            UNIVERSITY, RECTOR, MandateRegistry.OfficeRules({maxTermSeconds: 5 * 365 days, maxTerms: 2, singleHolder: true})
        );
        vm.expectRevert(MandateRegistry.TermTooLong.selector);
        mandates.appoint(UNIVERSITY, RECTOR, rector, t0, t0 + 6 * 365 days, 0);

        uint256 first = mandates.appoint(UNIVERSITY, RECTOR, rector, t0, t0 + 5 * 365 days, 0);
        vm.expectRevert(abi.encodeWithSelector(MandateRegistry.OfficeOccupied.selector, first));
        mandates.appoint(UNIVERSITY, RECTOR, makeAddr("other"), t0 + 365 days, t0 + 2 * 365 days, 0);

        mandates.appoint(UNIVERSITY, RECTOR, rector, t0 + 5 * 365 days, t0 + 10 * 365 days, 0);
        vm.expectRevert(MandateRegistry.TermLimitReached.selector);
        mandates.appoint(UNIVERSITY, RECTOR, rector, t0 + 10 * 365 days, t0 + 15 * 365 days, 0);
        vm.stopPrank();

        assertTrue(mandates.holdsOffice(rector, UNIVERSITY, RECTOR));
        vm.prank(admin);
        mandates.endEarly(first, keccak256("recalled"));
        assertFalse(mandates.holdsOffice(rector, UNIVERSITY, RECTOR));
        assertTrue(mandates.holdsOfficeAt(rector, UNIVERSITY, RECTOR, t0 + 6 * 365 days));
    }

    // Review 5: a mandate's end is recorded once, and a mandate needs a holder.
    function test_mandateEndsOnceAndNeedsAHolder() public {
        uint64 t0 = uint64(vm.getBlockTimestamp());
        vm.startPrank(admin);
        vm.expectRevert(MandateRegistry.ZeroHolder.selector);
        mandates.appoint(UNIVERSITY, RECTOR, address(0), t0, t0 + 365 days, 0);
        uint256 id = mandates.appoint(UNIVERSITY, RECTOR, makeAddr("dean"), t0, t0 + 365 days, 0);
        mandates.endEarly(id, keccak256("resigned"));
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.expectRevert(abi.encodeWithSelector(MandateRegistry.MandateAlreadyOver.selector, id));
        mandates.endEarly(id, keccak256("again, later"));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ upgrades

    function test_upgradeKeepsStateAndNeedsUpgrader() public {
        address v2 = address(new OrgStructureV2());
        vm.expectRevert();
        UUPSUpgradeable(address(org)).upgradeToAndCall(v2, "");

        vm.prank(admin);
        UUPSUpgradeable(address(org)).upgradeToAndCall(v2, "");
        assertEq(OrgStructureV2(address(org)).version(), "2");
        assertEq(org.memberCount(UNIVERSITY), 6);
    }

    /// A decision of the council issues a record and then upgrades the voting engine itself.
    function test_decisionIssuesRecordAndUpgradesEngine() public {
        vm.startPrank(admin);
        org.setMember(COUNCIL, a1, ACADEMIC);
        org.setMember(COUNCIL, a2, ACADEMIC);
        records.grantRole(records.issuerRole(REGULATION), address(voting));
        rules.configureRule(
            ISSUE_REGULATION,
            TokenStructureVotingRules.RuleConfig({
                exists: true,
                restrictTargets: true,
                restrictSelectors: true,
                votingPeriod: 1 days,
                quorumBps: 5000,
                approvalThresholdBps: 5001,
                minimumProposerWeight: 1
            })
        );
        rules.setActionContext(ISSUE_REGULATION, COUNCIL, true);
        rules.setActionTarget(ISSUE_REGULATION, address(records), true);
        rules.setActionTargetSelector(ISSUE_REGULATION, address(records), RecordRegistry.issue.selector, true);
        rules.setActionTarget(ISSUE_REGULATION, address(voting), true);
        rules.setActionTargetSelector(ISSUE_REGULATION, address(voting), UUPSUpgradeable.upgradeToAndCall.selector, true);
        voting.revokeRole(voting.UPGRADER_ROLE(), admin); // from now on only a decision can upgrade the engine
        vm.stopPrank();
        vm.roll(vm.getBlockNumber() + 1);

        address newEngine = address(new HierarchyVoting(address(0)));
        address[] memory targets = new address[](2);
        targets[0] = address(records);
        targets[1] = address(voting);
        uint256[] memory values = new uint256[](2);
        bytes[] memory calldatas = new bytes[](2);
        calldatas[0] = abi.encodeCall(RecordRegistry.issue, (REGULATION, UNIVERSITY, keccak256("statute"), "ipfs://statute", 0, 1));
        calldatas[1] = abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (newEngine, ""));

        vm.prank(a1);
        uint256 id = voting.propose(
            HierarchyVoting.ProposeInput({
                structure: address(org),
                rules: IHierarchyVotingRules(address(rules)),
                contextId: COUNCIL,
                actionId: ISSUE_REGULATION,
                targets: targets,
                values: values,
                calldatas: calldatas,
                description: "Adopt the statute and upgrade the voting engine"
            })
        );
        vm.prank(a1);
        voting.castVote(id, 1, "");
        vm.prank(a2);
        voting.castVote(id, 1, "");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        voting.execute(id);

        RecordRegistry.Record memory r = records.getRecord(1);
        assertEq(r.issuer, address(voting));
        assertEq(r.sourceProposalId, 1);
        bytes32 implSlot = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
        assertEq(address(uint160(uint256(vm.load(address(voting), implSlot)))), newEngine);
        assertEq(voting.proposalCount(), 1); // state survived the upgrade
    }
}
