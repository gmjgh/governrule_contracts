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
        address node = makeAddr("node3");
        vm.deal(operator, 20 ether);

        vm.prank(operator);
        vm.expectRevert(ValidatorRegistry.StakeTooLow.selector);
        validators.applyToValidate{value: 1 ether}(node, "enode://...");

        vm.prank(operator);
        validators.applyToValidate{value: 10 ether}(node, "enode://...");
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

    function test_cannotRemoveLastValidator() public {
        vm.startPrank(governance);
        validators.remove(v1, "");
        vm.expectRevert(ValidatorRegistry.LastValidator.selector);
        validators.remove(v2, "");
        vm.stopPrank();
    }

    function test_slashSendsStakeToGovernance() public {
        address operator = makeAddr("operator");
        address node = makeAddr("node3");
        vm.deal(operator, 10 ether);
        vm.prank(operator);
        validators.applyToValidate{value: 10 ether}(node, "");
        vm.prank(governance);
        validators.slash(node, 4 ether, governance);
        assertEq(governance.balance, 4 ether);
        assertEq(validators.validatorInfo(node).stake, 6 ether);
    }
}
