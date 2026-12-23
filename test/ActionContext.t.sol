// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Review 4: an action may be proposed only in the units listed for it, so a small unit cannot pass an
// organisation-wide action such as a treasury grant.
import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {UCreditTreasury} from "../contracts/modules/UCreditTreasury.sol";
import {IdentityRegistry} from "../contracts/modules/IdentityRegistry.sol";
import {TokenStructureVotingRules} from "../contracts/rules/TokenStructureVotingRules.sol";
import {IHierarchyTokenStructure} from "../contracts/interfaces/IHierarchyTokenStructure.sol";
import {IHierarchyVotingRules} from "../contracts/interfaces/IHierarchyVotingRules.sol";
import {UniversityModel} from "../contracts/examples/university/UniversityModel.sol";

contract ActionContextTest is Test {
    function _proxy(address impl, bytes memory init) internal returns (address) {
        return address(new ERC1967Proxy(impl, init));
    }

    function test_smallUnitCannotPassAnOrganisationWideAction() public {
        address admin = address(this);
        OrgStructure org = OrgStructure(_proxy(address(new OrgStructure()), abi.encodeCall(OrgStructure.initialize, (admin))));
        HierarchyVoting voting = HierarchyVoting(payable(_proxy(address(new HierarchyVoting(address(0))), abi.encodeCall(HierarchyVoting.initialize, (admin)))));
        TokenStructureVotingRules rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        voting.setRulesApproved(address(org), address(rules), true);
        IdentityRegistry identity = IdentityRegistry(_proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (admin))));
        UCreditTreasury treasury = UCreditTreasury(payable(_proxy(address(new UCreditTreasury(address(0))), abi.encodeCall(UCreditTreasury.initialize, (admin, identity)))));
        UniversityModel.configure(org);
        treasury.grantRole(treasury.GRANTER_ROLE(), address(voting));
        bytes32 grantAction = keccak256("action.treasury-grant");
        rules.configureRule(grantAction, TokenStructureVotingRules.RuleConfig({exists: true, restrictTargets: true, restrictSelectors: true, votingPeriod: 7 days, quorumBps: 5001, approvalThresholdBps: 5001, minimumProposerWeight: 1}));
        rules.setActionContext(grantAction, UniversityModel.ACADEMIC_COUNCIL, true);
        rules.setActionTarget(grantAction, address(treasury), true);
        rules.setActionTargetSelector(grantAction, address(treasury), UCreditTreasury.grant.selector, true);
        vm.deal(address(treasury), 1_000_000 ether);

        // the university has 300 members; one institute's council has a single member, the attacker
        address attacker = makeAddr("attacker");
        for (uint256 i = 0; i < 300; ++i) org.setMember(keccak256("unit.university"), address(uint160(0x1000 + i)), 1);
        bytes32 smallUnit = keccak256(abi.encode("unit.division.council", uint256(0)));
        org.setMember(smallUnit, attacker, 1);
        vm.roll(block.number + 2);

        address[] memory targets = new address[](1);
        targets[0] = address(treasury);
        uint256[] memory values = new uint256[](1);
        bytes[] memory calldatas = new bytes[](1);
        uint256 pot = address(treasury).balance;
        calldatas[0] = abi.encodeCall(UCreditTreasury.grant, (payable(attacker), pot, bytes32("thanks")));
        HierarchyVoting.ProposeInput memory input = HierarchyVoting.ProposeInput({
            structure: address(org), rules: IHierarchyVotingRules(address(rules)),
            contextId: smallUnit, // a unit the grant action is not listed for
            actionId: grantAction, targets: targets, values: values, calldatas: calldatas, description: "grant"
        });
        vm.prank(attacker);
        vm.expectRevert(HierarchyVoting.InvalidProposal.selector);
        voting.propose(input);

        // the attacker is not on the academic council, so proposing there needs the council itself
        input.contextId = UniversityModel.ACADEMIC_COUNCIL;
        vm.prank(attacker);
        vm.expectRevert(HierarchyVoting.InvalidProposal.selector);
        voting.propose(input);

        // a council member can propose it there, and the council's own quorum applies
        address member = makeAddr("council member");
        org.setMember(UniversityModel.ACADEMIC_COUNCIL, member, 1);
        vm.roll(block.number + 2);
        vm.prank(member);
        voting.propose(input);
        assertEq(attacker.balance, 0);
    }

    // Review 5: an action can need a minimum number of members in its unit, so the first members of a new council
    // cannot pass it alone.
    function test_minimumMembersBeforeAnActionCanBeProposed() public {
        address admin = address(this);
        OrgStructure org = OrgStructure(_proxy(address(new OrgStructure()), abi.encodeCall(OrgStructure.initialize, (admin))));
        HierarchyVoting voting = HierarchyVoting(payable(_proxy(address(new HierarchyVoting(address(0))), abi.encodeCall(HierarchyVoting.initialize, (admin)))));
        TokenStructureVotingRules rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        voting.setRulesApproved(address(org), address(rules), true);
        UniversityModel.configure(org);
        bytes32 action = keccak256("action.treasury-grant");
        rules.configureRule(action, TokenStructureVotingRules.RuleConfig({exists: true, restrictTargets: false, restrictSelectors: false, votingPeriod: 7 days, quorumBps: 5001, approvalThresholdBps: 5001, minimumProposerWeight: 1}));
        rules.setActionContext(action, UniversityModel.ACADEMIC_COUNCIL, true);
        rules.setMinimumMembers(action, 3);
        address first = makeAddr("first member");
        org.setMember(UniversityModel.ACADEMIC_COUNCIL, first, 1);
        vm.roll(block.number + 2);
        address[] memory targets = new address[](1);
        targets[0] = address(0xdead);
        HierarchyVoting.ProposeInput memory input = HierarchyVoting.ProposeInput({
            structure: address(org), rules: IHierarchyVotingRules(address(rules)),
            contextId: UniversityModel.ACADEMIC_COUNCIL, actionId: action,
            targets: targets, values: new uint256[](1), calldatas: new bytes[](1), description: "grant"
        });
        vm.prank(first);
        vm.expectRevert(HierarchyVoting.InvalidProposal.selector);
        voting.propose(input);
        org.setMember(UniversityModel.ACADEMIC_COUNCIL, makeAddr("second"), 1);
        org.setMember(UniversityModel.ACADEMIC_COUNCIL, makeAddr("third"), 1);
        vm.roll(block.number + 2);
        vm.prank(first);
        voting.propose(input);
    }
}
