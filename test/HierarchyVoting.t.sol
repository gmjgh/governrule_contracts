// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {UniversityFixture} from "./Base.t.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {TokenStructureVotingRules} from "../contracts/rules/TokenStructureVotingRules.sol";
import {IHierarchyVotingRules} from "../contracts/interfaces/IHierarchyVotingRules.sol";
import {IHierarchyTokenStructure} from "../contracts/interfaces/IHierarchyTokenStructure.sol";

contract Budget {
    uint256 public value;

    function set(uint256 v) external {
        value = v;
    }
}

contract HierarchyVotingTest is UniversityFixture {
    bytes32 internal constant APPROVE_BUDGET = keccak256("APPROVE_BUDGET");

    HierarchyVoting internal voting;
    TokenStructureVotingRules internal rules;
    Budget internal budget;

    uint256 internal voterKey = 0xA11CE;
    address internal voter;

    function setUp() public {
        _deployOrg();
        voter = vm.addr(voterKey);
        voting = HierarchyVoting(
            payable(_proxy(address(new HierarchyVoting(address(0))), abi.encodeCall(HierarchyVoting.initialize, (admin))))
        );
        rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        budget = new Budget();

        vm.startPrank(admin);
        voting.setRulesApproved(address(org), address(rules), true);
        org.setMember(COUNCIL, a1, ACADEMIC);
        org.setMember(COUNCIL, a2, ACADEMIC);
        org.setMember(COUNCIL, voter, STUDENT);
        rules.configureRule(
            APPROVE_BUDGET,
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
        rules.setActionContext(APPROVE_BUDGET, COUNCIL, true);
        rules.setActionTarget(APPROVE_BUDGET, address(budget), true);
        rules.setActionTargetSelector(APPROVE_BUDGET, address(budget), Budget.set.selector, true);
        rules.setVotingDelay(APPROVE_BUDGET, 1 hours);
        vm.stopPrank();
        vm.roll(vm.getBlockNumber() + 1);
    }

    function _propose() internal returns (uint256 id) {
        address[] memory targets = new address[](1);
        targets[0] = address(budget);
        uint256[] memory values = new uint256[](1);
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = abi.encodeCall(Budget.set, (42));
        vm.prank(a1);
        id = voting.propose(
            HierarchyVoting.ProposeInput({
                structure: address(org),
                rules: IHierarchyVotingRules(address(rules)),
                contextId: COUNCIL,
                actionId: APPROVE_BUDGET,
                targets: targets,
                values: values,
                calldatas: calldatas,
                description: "Approve the 2027 budget"
            })
        );
    }

    function test_rulesDetectSnapshotSupport() public view {
        assertTrue(rules.snapshotAware());
    }

    function test_votingDelay() public {
        uint256 id = _propose();
        vm.prank(a1);
        vm.expectRevert(HierarchyVoting.ProposalNotActive.selector);
        voting.castVote(id, 1, "");
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        vm.prank(a1);
        voting.castVote(id, 1, "");
    }

    function test_lateMemberCannotVoteRemovedMemberCan() public {
        uint256 id = _propose();
        address late = makeAddr("late");
        vm.startPrank(admin);
        org.setMember(COUNCIL, late, ACADEMIC);
        org.setMember(COUNCIL, a2, 0);
        vm.stopPrank();
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(vm.getBlockTimestamp() + 1 hours);

        vm.prank(late);
        vm.expectRevert(HierarchyVoting.InvalidVote.selector);
        voting.castVote(id, 1, "");

        vm.prank(a2);
        voting.castVote(id, 1, "removed after the snapshot, still eligible");
    }

    function test_executesAfterMajority() public {
        uint256 id = _propose();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        vm.prank(a1);
        voting.castVote(id, 1, "");
        vm.prank(a2);
        voting.castVote(id, 1, "");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        voting.execute(id);
        assertEq(budget.value(), 42);
        assertEq(voting.proposalCount(), 1);
    }

    // Review 5: once voting has ended the proposer cannot cancel, and a passed decision still executes after the
    // proposer has left the unit.
    function test_passedDecisionOutlivesItsProposer() public {
        uint256 id = _propose();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        vm.prank(a1);
        voting.castVote(id, 1, "");
        vm.prank(a2);
        voting.castVote(id, 1, "");
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.prank(a1);
        vm.expectRevert(HierarchyVoting.ProposalNotActive.selector);
        voting.cancel(id);
        vm.prank(admin);
        org.setMember(COUNCIL, a1, 0); // the proposer leaves the council
        vm.roll(vm.getBlockNumber() + 1);
        voting.execute(id);
        assertEq(budget.value(), 42);
    }

    function test_proposerCanCancelWhileVoting() public {
        uint256 id = _propose();
        vm.prank(a1);
        voting.cancel(id);
        assertEq(uint8(voting.state(id)), uint8(HierarchyVoting.ProposalState.Canceled));
    }

    function test_castVoteBySigIsGaslessForVoter() public {
        uint256 id = _propose();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _signBallot(id, 1, voter, voting.nonces(voter), "for");
        vm.prank(makeAddr("relayer"));
        uint256 weight = voting.castVoteBySig(id, 1, voter, "for", sig);
        assertEq(weight, 1);
        assertTrue(voting.hasVoted(id, voter));

        vm.expectRevert(HierarchyVoting.InvalidSignature.selector);
        voting.castVoteBySig(id, 1, voter, "for", sig);
    }

    function test_bySigRejectsWrongSigner() public {
        uint256 id = _propose();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _signBallot(id, 1, a1, voting.nonces(a1), "");
        vm.expectRevert(HierarchyVoting.InvalidSignature.selector);
        voting.castVoteBySig(id, 1, a1, "", sig);
    }

    function _signBallot(uint256 id, uint8 support, address who, uint256 nonce, string memory reason)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash =
            keccak256(abi.encode(voting.BALLOT_TYPEHASH(), id, support, who, nonce, keccak256(bytes(reason))));
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = voting.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(voterKey, keccak256(abi.encodePacked("\x19\x01", domain, structHash)));
        return abi.encodePacked(r, s, v);
    }
}
