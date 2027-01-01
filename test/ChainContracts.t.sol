// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {GasExemptionRegistry} from "../contracts/chain/GasExemptionRegistry.sol";
import {ValidatorRegistry} from "../contracts/chain/ValidatorRegistry.sol";

contract ChainContractsTest is Test {
    address internal governance = makeAddr("governance");
    GasExemptionRegistry internal gas;
    ValidatorRegistry internal validators;
    address internal v1 = makeAddr("v1");
    address internal v2 = makeAddr("v2");

    function setUp() public {
        gas = new GasExemptionRegistry(governance, 5_000_000, 50_000_000, 7200);
        address[] memory initial = new address[](2);
        initial[0] = v1;
        initial[1] = v2;
        validators = new ValidatorRegistry(governance, initial, 10 ether, 7 days, 25);
    }

    function test_exemptionByGovernanceOnly() public {
        address relayer = makeAddr("relayer");
        vm.expectRevert();
        gas.setExemption(relayer, true, 0, 0, 0);

        vm.prank(governance);
        gas.setExemption(relayer, true, 0, 0, uint64(vm.getBlockTimestamp() + 30 days));
        (bool exempt, uint64 perBlock, uint64 perEpoch, uint64 epoch) = gas.exemptionOf(relayer);
        assertTrue(exempt);
        assertEq(perBlock, 5_000_000);
        assertEq(perEpoch, 50_000_000);
        assertEq(epoch, 7200);
        assertEq(gas.exemptCount(), 1);

        vm.warp(vm.getBlockTimestamp() + 31 days);
        assertFalse(gas.isExempt(relayer));

        vm.prank(governance);
        gas.setExemption(relayer, false, 0, 0, 0);
        assertEq(gas.exemptCount(), 0);
    }

    function test_validatorAdmissionByVote() public {
        address operator = makeAddr("operator");
        (address node, uint256 nodeKey) = makeAddrAndKey("node3");
        vm.deal(operator, 20 ether);
        bytes memory sig = _sign(nodeKey, operator);

        vm.prank(operator);
        vm.expectRevert(ValidatorRegistry.StakeTooLow.selector);
        validators.applyToValidate{value: 1 ether}(node, "enode://...", sig);

        vm.prank(operator);
        validators.applyToValidate{value: 10 ether}(node, "enode://...", sig);
        assertEq(validators.getValidators().length, 2);

        vm.prank(governance);
        validators.admit(node);
        assertEq(validators.getValidators().length, 3);

        vm.prank(governance);
        validators.remove(node, "left the consortium");
        assertEq(validators.getValidators().length, 2);

        vm.prank(operator);
        vm.expectRevert(ValidatorRegistry.StillUnbonding.selector);
        validators.withdrawStake(node);

        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.prank(operator);
        validators.withdrawStake(node);
        assertEq(operator.balance, 20 ether);
    }

    function _sign(uint256 nodeKey, address operator) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(nodeKey, validators.applicationDigest(operator));
        return abi.encodePacked(r, s_, v);
    }

    // Review 5: nobody can claim another node's address, and an application can be taken back.
    function test_applicationNeedsTheNodeKeyAndCanBeWithdrawn() public {
        address operator = makeAddr("operator");
        address squatter = makeAddr("squatter");
        (address node, uint256 nodeKey) = makeAddrAndKey("node3");
        vm.deal(operator, 10 ether);
        vm.deal(squatter, 10 ether);
        bytes memory forOperator = _sign(nodeKey, operator);
        vm.prank(squatter);
        vm.expectRevert(ValidatorRegistry.NotValidatorKey.selector);
        validators.applyToValidate{value: 10 ether}(node, "", forOperator); // signed for someone else
        vm.prank(squatter);
        vm.expectRevert(ValidatorRegistry.NotValidatorKey.selector);
        validators.applyToValidate{value: 10 ether}(node, "", "");
        vm.prank(operator);
        validators.applyToValidate{value: 10 ether}(node, "", forOperator);
        vm.prank(squatter);
        vm.expectRevert(ValidatorRegistry.NotOperator.selector);
        validators.withdrawApplication(node);
        vm.prank(operator);
        validators.withdrawApplication(node);
        assertEq(operator.balance, 10 ether);
    }

    function test_cannotRemoveLastValidator() public {
        vm.startPrank(governance);
        validators.remove(v1, "");
        vm.expectRevert(ValidatorRegistry.LastValidator.selector);
        validators.remove(v2, "");
        vm.stopPrank();
    }

    function test_slashSendsStakeToGovernance() public {
        address operator = makeAddr("operator");
        (address node, uint256 nodeKey) = makeAddrAndKey("node3");
        vm.deal(operator, 10 ether);
        bytes memory sig = _sign(nodeKey, operator);
        vm.prank(operator);
        validators.applyToValidate{value: 10 ether}(node, "", sig);
        vm.prank(governance);
        validators.slash(node, 4 ether, governance);
        assertEq(governance.balance, 4 ether);
        assertEq(validators.validatorInfo(node).stake, 6 ether);
    }
}

contract GasExemptionLayoutTest is Test {
    /// The Besu fork reads these slots directly; this test pins the layout.
    function test_storageLayoutMatchesClient() public {
        address governance = makeAddr("governance");
        GasExemptionRegistry gas = new GasExemptionRegistry(governance, 5_000_000, 50_000_000, 7200);
        address sender = 0x1111111111111111111111111111111111111111;
        vm.prank(governance);
        gas.setExemption(sender, true, 1_000_000, 0, 2000);

        uint256 defaults = uint256(vm.load(address(gas), bytes32(uint256(1))));
        assertEq(uint64(defaults), 5_000_000);
        assertEq(uint64(defaults >> 64), 50_000_000);
        assertEq(uint64(defaults >> 128), 7200);

        bytes32 slot = keccak256(abi.encode(sender, uint256(2)));
        assertEq(slot, 0x06bb1b9bc4293ba066a12274418b7ea4df183c2e4e6b39591987369520ca3956);
        uint256 packed = uint256(vm.load(address(gas), slot));
        assertEq(packed & 0xff, 1);
        assertEq(uint64(packed >> 8), 1_000_000);
        assertEq(uint64(packed >> 72), 0);
        assertEq(uint64(packed >> 136), 2000);
    }

    /// Allowances sit at slot 5 in one word: remaining, gasPerBlock, validFrom, validUntil (64 bits each).
    function test_allowanceLayoutMatchesClient() public {
        address governance = makeAddr("governance");
        GasExemptionRegistry gas = new GasExemptionRegistry(governance, 5_000_000, 50_000_000, 7200);
        address relayer = 0x1111111111111111111111111111111111111111;
        vm.warp(1000);
        vm.prank(governance);
        gas.grantAllowance(relayer, 200_000_000_000, 60_000_000, 1500, 9000, "rector election");
        bytes32 slot = keccak256(abi.encode(relayer, uint256(5)));
        uint256 packed = uint256(vm.load(address(gas), slot));
        assertEq(uint64(packed), 200_000_000_000);
        assertEq(uint64(packed >> 64), 60_000_000);
        assertEq(uint64(packed >> 128), 1500);
        assertEq(uint64(packed >> 192), 9000);
        (,,,, bool active) = gas.allowanceOf(relayer);
        assertFalse(active, "not yet");
        vm.warp(1500);
        (,,,, active) = gas.allowanceOf(relayer);
        assertTrue(active);
        // the client lowers `remaining` as transactions draw on it
        vm.store(address(gas), slot, bytes32(packed - 1_000_000));
        (uint64 remaining,,,,) = gas.allowanceOf(relayer);
        assertEq(remaining, 200_000_000_000 - 1_000_000);
        vm.expectRevert();
        gas.grantAllowance(relayer, 1, 0, 0, 2000, "not by vote");
        vm.prank(governance);
        vm.expectRevert(GasExemptionRegistry.InvalidAllowance.selector);
        gas.grantAllowance(relayer, 1, 0, 3000, 2000, "ends before it starts");
        vm.prank(governance);
        gas.grantAllowance(relayer, 0, 0, 0, 0, "revoked");
        assertEq(uint256(vm.load(address(gas), slot)), 0);
    }
}
