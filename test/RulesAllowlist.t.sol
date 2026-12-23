// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {IHierarchyVotingRules} from "../contracts/interfaces/IHierarchyVotingRules.sol";
import {UCreditTreasury} from "../contracts/modules/UCreditTreasury.sol";
import {IdentityRegistry} from "../contracts/modules/IdentityRegistry.sol";

/// Rules that let anyone pass anything: quorum 0, threshold 0, one-second vote.
contract RogueRules is IHierarchyVotingRules {
    function votingPeriod(address, bytes32, bytes32) external pure returns (uint64) { return 1; }
    function approvalThresholdBps(address, bytes32, bytes32) external pure returns (uint256) { return 0; }
    function quorumVotes(address, bytes32, bytes32) external pure returns (uint256) { return 0; }
    function validateProposal(ProposalValidation calldata) external pure returns (bool) { return true; }
    function canVote(address, address, bytes32, bytes32, uint64) external pure returns (bool) { return true; }
    function votingPower(address, address, bytes32, bytes32, uint64) external pure returns (uint256) { return 1; }
}

contract RulesAllowlistTest is Test {
    address admin = makeAddr("admin");
    address attacker = makeAddr("attacker");
    HierarchyVoting voting;
    UCreditTreasury treasury;
    RogueRules rogue;

    function setUp() public {
        voting = HierarchyVoting(payable(address(new ERC1967Proxy(address(new HierarchyVoting(address(0))), abi.encodeCall(HierarchyVoting.initialize, (admin))))));
        IdentityRegistry ids = IdentityRegistry(address(new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (admin)))));
        treasury = UCreditTreasury(payable(address(new ERC1967Proxy(address(new UCreditTreasury(address(0))), abi.encodeCall(UCreditTreasury.initialize, (admin, ids))))));
        bytes32 granter = treasury.GRANTER_ROLE();
        vm.prank(admin);
        treasury.grantRole(granter, address(voting));
        vm.deal(address(treasury), 1000 ether);
        vm.roll(10);
        rogue = new RogueRules();
    }

    function _input(IHierarchyVotingRules rules) internal view returns (HierarchyVoting.ProposeInput memory) {
        address[] memory targets = new address[](1);
        targets[0] = address(treasury);
        uint256[] memory values = new uint256[](1);
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = abi.encodeCall(UCreditTreasury.grant, (payable(attacker), 1000 ether, bytes32(0)));
        return HierarchyVoting.ProposeInput({structure: address(0), rules: rules, contextId: 0, actionId: 0, targets: targets, values: values, calldatas: calldatas, description: "x"});
    }

    function test_proposalWithUnapprovedRulesIsRejected() public {
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(HierarchyVoting.RulesNotApproved.selector, address(0), address(rogue)));
        voting.propose(_input(IHierarchyVotingRules(address(rogue))));
        assertEq(attacker.balance, 0);
    }

    function test_onlyAdminOrGovernanceApprovesRules() public {
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, bytes32(0)));
        voting.setRulesApproved(address(0), address(rogue), true);

        vm.prank(address(voting));
        voting.setRulesApproved(address(0), address(rogue), true);
        assertTrue(voting.approvedRules(address(0), address(rogue)));
    }

    function test_withdrawnRulesStopProposalsAlreadyMade() public {
        vm.prank(admin);
        voting.setRulesApproved(address(0), address(rogue), true);
        vm.prank(attacker);
        uint256 id = voting.propose(_input(IHierarchyVotingRules(address(rogue))));
        vm.prank(attacker);
        voting.castVote(id, 1, "");
        vm.prank(admin);
        voting.setRulesApproved(address(0), address(rogue), false);
        vm.warp(block.timestamp + 2);
        vm.prank(attacker);
        assertEq(uint8(voting.state(id)), uint8(HierarchyVoting.ProposalState.Defeated));
        vm.expectRevert(HierarchyVoting.ProposalNotExecutable.selector);
        voting.execute(id);
        assertEq(attacker.balance, 0);
    }

    function test_withdrawnRulesStopNewProposals() public {
        vm.prank(admin);
        voting.setRulesApproved(address(0), address(rogue), true);
        vm.prank(admin);
        voting.setRulesApproved(address(0), address(rogue), false);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(HierarchyVoting.RulesNotApproved.selector, address(0), address(rogue)));
        voting.propose(_input(IHierarchyVotingRules(address(rogue))));
    }
}
