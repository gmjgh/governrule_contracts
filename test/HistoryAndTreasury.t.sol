// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC2771Forwarder} from "@openzeppelin/contracts/metatx/ERC2771Forwarder.sol";
import {HistoryIndex} from "../contracts/core/HistoryIndex.sol";
import {RecordRegistry} from "../contracts/modules/RecordRegistry.sol";
import {IdentityRegistry} from "../contracts/modules/IdentityRegistry.sol";
import {UCreditTreasury} from "../contracts/modules/UCreditTreasury.sol";

contract HistoryAndTreasuryTest is Test {
    bytes32 internal constant SSO = keccak256("identity.university-sso");
    bytes32 internal constant EMAIL = keccak256("identity.email-link");
    bytes32 internal constant MINUTES = keccak256("record.minutes");
    bytes32 internal constant SENATE = keccak256("unit.senate");

    address internal admin = makeAddr("admin");
    address internal verifier = makeAddr("verifier");
    address internal clerk = makeAddr("clerk");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    HistoryIndex internal history;
    RecordRegistry internal records;
    IdentityRegistry internal ids;
    UCreditTreasury internal treasury;
    ERC2771Forwarder internal forwarder;

    function _proxy(address impl, bytes memory init) internal returns (address) {
        return address(new ERC1967Proxy(impl, init));
    }

    function setUp() public {
        vm.warp(1_800_000_000);
        forwarder = new ERC2771Forwarder("UniversitasForwarder");
        history = HistoryIndex(_proxy(address(new HistoryIndex()), abi.encodeCall(HistoryIndex.initialize, (admin))));
        records =
            RecordRegistry(_proxy(address(new RecordRegistry()), abi.encodeCall(RecordRegistry.initialize, (admin))));
        ids = IdentityRegistry(
            _proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (admin)))
        );
        treasury = UCreditTreasury(
            payable(_proxy(
                    address(new UCreditTreasury(address(forwarder))),
                    abi.encodeCall(UCreditTreasury.initialize, (admin, ids))
                ))
        );
        vm.startPrank(admin);
        history.grantRole(history.WRITER_ROLE(), address(records));
        history.grantRole(history.WRITER_ROLE(), address(ids));
        history.grantRole(history.WRITER_ROLE(), address(treasury));
        records.setHistoryIndex(address(history));
        ids.setHistoryIndex(address(history));
        treasury.setHistoryIndex(address(history));
        records.grantRole(records.issuerRole(MINUTES), clerk);
        ids.grantRole(ids.VERIFIER_ROLE(), verifier);
        ids.setProvider(SSO, "university-sso", true, 365 days);
        ids.setProvider(EMAIL, "email-link", true, 365 days);
        treasury.setAllowanceProvider(SSO, true);
        treasury.configureAllowance(
            UCreditTreasury.AllowanceConfig({
                enabled: true,
                amountPerPeriod: 10 ether,
                budgetPerPeriod: 20 ether,
                periodSeconds: 30 days,
                startsAt: uint64(vm.getBlockTimestamp())
            })
        );
        vm.stopPrank();
        vm.deal(address(treasury), 1_000 ether);
    }

    // ------------------------------------------------------------------ history

    function test_modulesFileEntriesUnderAccountUnitKindAndModule() public {
        vm.startPrank(clerk);
        for (uint256 i = 1; i <= 3; ++i) {
            records.issue(MINUTES, SENATE, keccak256(abi.encode(i)), "ipfs://minutes", 0, 0);
            vm.roll(vm.getBlockNumber() + 10);
        }
        vm.stopPrank();

        assertEq(history.entryCount(), 3);
        assertEq(history.count(history.accountKey(clerk)), 3);
        assertEq(history.count(history.unitKey(SENATE)), 3);
        assertEq(history.count(history.kindKey(keccak256("record.issued"))), 3);
        assertEq(history.count(history.moduleKey(address(records))), 3);

        (uint256[] memory newest, HistoryIndex.Entry[] memory e) = history.page(history.unitKey(SENATE), 0, 2, true);
        assertEq(newest.length, 2);
        assertEq(newest[0], 2);
        assertEq(uint256(e[0].ref), 3); // record id 3 is the latest
        assertEq(e[0].module, address(records));
        assertEq(e[0].extra, MINUTES);

        (uint256[] memory oldest,) = history.page(history.unitKey(SENATE), 2, 5, false);
        assertEq(oldest.length, 1);
        assertEq(oldest[0], 2);

        (uint256[] memory none,) = history.page(history.unitKey(SENATE), 9, 5, true);
        assertEq(none.length, 0);
    }

    function test_pageInBlocksRespectsRangeAndScanLimit() public {
        uint64 start = uint64(vm.getBlockNumber());
        vm.startPrank(clerk);
        for (uint256 i = 1; i <= 5; ++i) {
            records.issue(MINUTES, SENATE, keccak256(abi.encode(i)), "", 0, 0);
            vm.roll(vm.getBlockNumber() + 10);
        }
        vm.stopPrank();
        bytes32 key = history.unitKey(SENATE);
        // entries were written at start, +10, +20, +30, +40
        uint256[] memory mid = history.pageInBlocks(key, start + 10, start + 30, 100);
        assertEq(mid.length, 3);
        assertEq(mid[0], 3);
        assertEq(mid[2], 1);
        uint256[] memory capped = history.pageInBlocks(key, start, start + 40, 2);
        assertEq(capped.length, 2);
    }

    function test_leanKindsSkipKindAndModuleLists() public {
        vm.prank(admin);
        history.setLean(keccak256("record.issued"), true);
        vm.prank(clerk);
        records.issue(MINUTES, SENATE, keccak256("lean"), "", 0, 0);
        assertEq(history.count(history.accountKey(clerk)), 1);
        assertEq(history.count(history.kindKey(keccak256("record.issued"))), 0);
        assertEq(history.count(history.moduleKey(address(records))), 0);
        vm.expectRevert();
        history.setLean(keccak256("record.issued"), false);
    }

    function test_onlyWritersAppend() public {
        bytes32[] memory keys = new bytes32[](0);
        vm.expectRevert();
        history.append(keccak256("forged"), bytes32(0), bytes32(0), keys);
    }

    function test_moduleWithoutIndexStillWorks() public {
        vm.prank(admin);
        records.setHistoryIndex(address(0));
        vm.prank(clerk);
        records.issue(MINUTES, SENATE, keccak256("x"), "", 0, 0);
        assertEq(history.entryCount(), 0);
        assertEq(records.recordCount(), 1);
    }

    // ------------------------------------------------------------------ treasury

    function _verify(address who, bytes32 provider, string memory subject) internal {
        bytes32 c = ids.commitmentOf(keccak256("salt"), provider, subject);
        vm.prank(verifier);
        ids.bind(who, provider, c);
    }

    function test_verifiedPersonClaimsOncePerPeriod() public {
        _verify(alice, SSO, "alice");
        assertTrue(treasury.canClaim(alice, SSO));
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        assertEq(alice.balance, 10 ether);
        assertFalse(treasury.canClaim(alice, SSO));

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.AlreadyClaimed.selector, 0));
        treasury.claimAllowance(SSO);

        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        assertEq(alice.balance, 20 ether);
        assertEq(history.count(history.accountKey(alice)), 3); // bound + 2 claims
    }

    function test_samePersonOnNewWalletCannotClaimTwice() public {
        _verify(alice, SSO, "alice");
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        address aliceNewKey = makeAddr("alice-new-key");
        _verify(aliceNewKey, SSO, "alice"); // same identity commitment, new wallet
        vm.prank(aliceNewKey);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.AlreadyClaimed.selector, 0));
        treasury.claimAllowance(SSO);
    }

    // Review 4: one wallet verified by two allowance providers still claims once per period.
    function test_oneWalletTwoProvidersClaimsOnce() public {
        vm.prank(admin);
        treasury.setAllowanceProvider(EMAIL, true);
        _verify(alice, SSO, "alice");
        _verify(alice, EMAIL, "alice@example.org");
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        assertFalse(treasury.canClaim(alice, EMAIL));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.AlreadyClaimed.selector, 0));
        treasury.claimAllowance(EMAIL);
    }

    // Review 5: a new schedule restarts period numbers, but not who has claimed in the current period.
    function test_newScheduleDoesNotAllowARepeatClaim() public {
        _verify(alice, SSO, "alice");
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        (bool enabled, uint128 amount, uint128 budget, uint64 period,) = treasury.allowance();
        vm.prank(admin);
        treasury.configureAllowance(
            UCreditTreasury.AllowanceConfig({enabled: enabled, amountPerPeriod: amount, budgetPerPeriod: budget, periodSeconds: period, startsAt: uint64(vm.getBlockTimestamp())})
        );
        assertFalse(treasury.canClaim(alice, SSO));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.AlreadyClaimed.selector, 0));
        treasury.claimAllowance(SSO);
        vm.warp(vm.getBlockTimestamp() + period);
        assertTrue(treasury.canClaim(alice, SSO));
    }

    function test_emailOnlyAndUnverifiedCannotClaim() public {
        _verify(bob, EMAIL, "bob@example.org");
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.ProviderNotAllowed.selector, EMAIL));
        treasury.claimAllowance(EMAIL);
        vm.prank(bob);
        vm.expectRevert(UCreditTreasury.NotVerified.selector);
        treasury.claimAllowance(SSO);
    }

    function test_periodBudgetCapsClaims() public {
        address carol = makeAddr("carol");
        _verify(alice, SSO, "alice");
        _verify(bob, SSO, "bob");
        _verify(carol, SSO, "carol");
        vm.prank(alice);
        treasury.claimAllowance(SSO);
        vm.prank(bob);
        treasury.claimAllowance(SSO);
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(UCreditTreasury.BudgetExhausted.selector, 0));
        treasury.claimAllowance(SSO);
    }

    function test_gaslessClaimThroughForwarder() public {
        (address dave, uint256 daveKey) = makeAddrAndKey("dave");
        _verify(dave, SSO, "dave");
        ERC2771Forwarder.ForwardRequestData memory req = ERC2771Forwarder.ForwardRequestData({
            from: dave,
            to: address(treasury),
            value: 0,
            gas: 1_000_000,
            deadline: uint48(vm.getBlockTimestamp() + 1 hours),
            data: abi.encodeCall(UCreditTreasury.claimAllowance, (SSO)),
            signature: ""
        });
        bytes32 typehash = keccak256(
            "ForwardRequest(address from,address to,uint256 value,uint256 gas,uint256 nonce,uint48 deadline,bytes data)"
        );
        bytes32 structHash = keccak256(
            abi.encode(
                typehash,
                req.from,
                req.to,
                req.value,
                req.gas,
                forwarder.nonces(dave),
                req.deadline,
                keccak256(req.data)
            )
        );
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = forwarder.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(daveKey, keccak256(abi.encodePacked("\x19\x01", domain, structHash)));
        req.signature = abi.encodePacked(r, s, v);
        vm.prank(makeAddr("relayer"));
        forwarder.execute(req);
        assertEq(dave.balance, 10 ether);
    }

    function test_grantsOnlyByGranterRole() public {
        vm.prank(alice);
        vm.expectRevert();
        treasury.grant(payable(alice), 1 ether, keccak256("app grant"));
        vm.prank(admin);
        treasury.grant(payable(bob), 50 ether, keccak256("app grant"));
        assertEq(bob.balance, 50 ether);
        assertEq(treasury.totalGranted(), 50 ether);
        vm.prank(admin);
        vm.expectRevert(UCreditTreasury.InsufficientFunds.selector);
        treasury.grant(payable(bob), 10_000 ether, bytes32(0));
    }

    function test_invalidAllowanceConfigRejected() public {
        vm.prank(admin);
        vm.expectRevert(UCreditTreasury.InvalidConfig.selector);
        treasury.configureAllowance(
            UCreditTreasury.AllowanceConfig({
                enabled: true, amountPerPeriod: 10, budgetPerPeriod: 5, periodSeconds: 1, startsAt: 0
            })
        );
    }
}
