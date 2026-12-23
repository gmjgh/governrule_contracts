// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {MasterAccessNFT} from "../contracts/MasterAccessNFT.sol";

// Review 5: a scope removed and added again used to be listed twice, so transfers moved its access twice.
contract MasterAccessNFTTest is Test {
    MasterAccessNFT internal nft;
    address internal structure = makeAddr("structure");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        nft = new MasterAccessNFT(address(this));
        nft.addSupportedStructure(structure, "University", "");
    }

    function test_scopeRemovedAndAddedAgainMovesOnce() public {
        uint256 id = nft.mint(alice, false, new address[](0), "");
        nft.addTokenScope(id, structure);
        nft.removeTokenScope(id, structure);
        nft.addTokenScope(id, structure);
        assertEq(nft.tokenScopes(id).length, 1);

        vm.prank(alice);
        nft.transferFrom(alice, bob, id); // used to underflow the old holder's count
        assertFalse(nft.canGovern(alice, structure));
        assertTrue(nft.canGovern(bob, structure));

        nft.removeTokenScope(id, structure);
        assertFalse(nft.canGovern(bob, structure));
        nft.burn(id);
    }
}
