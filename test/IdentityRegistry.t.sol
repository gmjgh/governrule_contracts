// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IdentityRegistry} from "../contracts/modules/IdentityRegistry.sol";

contract IdentityRegistryTest is Test {
    bytes32 internal constant SSO = keccak256("identity.university-sso");
    IdentityRegistry internal ids;
    address internal admin = makeAddr("admin");
    address internal verifier = makeAddr("api-verifier");
    address internal alice = makeAddr("alice");

    function setUp() public {
        ids = IdentityRegistry(
            address(new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (admin))))
        );
        vm.startPrank(admin);
        ids.grantRole(ids.VERIFIER_ROLE(), verifier);
        ids.setProvider(SSO, "university-sso", true, 365 days);
        vm.stopPrank();
    }

    function test_bindStoresOnlyACommitment() public {
        bytes32 c = ids.commitmentOf(keccak256("salt"), SSO, "alice@university.example");
        vm.prank(verifier);
        ids.bind(alice, SSO, c);
        assertTrue(ids.isVerified(alice, SSO));
        assertTrue(ids.isVerifiedByAny(alice));
        assertEq(ids.accountOfIdentity(c), alice);
        vm.warp(vm.getBlockTimestamp() + 366 days);
        assertFalse(ids.isVerified(alice, SSO));
    }

    function test_reboundIdentityRevokesOldAccount() public {
        bytes32 c = ids.commitmentOf(keccak256("salt"), SSO, "alice");
        address newKey = makeAddr("alice-new-key");
        vm.startPrank(verifier);
        ids.bind(alice, SSO, c);
        ids.bind(newKey, SSO, c);
        vm.stopPrank();
        assertFalse(ids.isVerified(alice, SSO));
        assertTrue(ids.isVerified(newKey, SSO));
    }

    function test_onlyVerifierBindsAndDisabledProviderRejects() public {
        vm.expectRevert();
        ids.bind(alice, SSO, bytes32(uint256(1)));
        vm.prank(admin);
        ids.setProvider(SSO, "university-sso", false, 0);
        vm.prank(verifier);
        vm.expectRevert(abi.encodeWithSelector(IdentityRegistry.ProviderDisabled.selector, SSO));
        ids.bind(alice, SSO, bytes32(uint256(1)));
    }
}
