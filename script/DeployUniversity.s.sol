// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {ERC2771Forwarder} from "@openzeppelin/contracts/metatx/ERC2771Forwarder.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {TokenStructureVotingRules} from "../contracts/rules/TokenStructureVotingRules.sol";
import {IHierarchyTokenStructure} from "../contracts/interfaces/IHierarchyTokenStructure.sol";
import {MultiRoundElection} from "../contracts/elections/MultiRoundElection.sol";
import {GasExemptionRegistry} from "../contracts/chain/GasExemptionRegistry.sol";
import {ValidatorRegistry} from "../contracts/chain/ValidatorRegistry.sol";
import {UniversityModel} from "../contracts/examples/university/UniversityModel.sol";

/// @notice Deploys the reference model of a multi-institute technical university on Universitas (or anvil).
/// Run: forge script script/DeployUniversity.s.sol --rpc-url $RPC --broadcast --private-key $KEY
contract DeployUniversity is Script {
    function run() external {
        address admin = msg.sender;
        vm.startBroadcast();

        ERC2771Forwarder forwarder = new ERC2771Forwarder("UniversitasForwarder");
        OrgStructure org = new OrgStructure(admin);
        HierarchyVoting voting = new HierarchyVoting(address(forwarder));
        TokenStructureVotingRules rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        MultiRoundElection elections = new MultiRoundElection(admin, address(forwarder));
        GasExemptionRegistry gas = new GasExemptionRegistry(admin, 5_000_000, 50_000_000, 7_200);
        address[] memory initialValidators = new address[](1);
        initialValidators[0] = admin;
        ValidatorRegistry validators = new ValidatorRegistry(admin, initialValidators, 1_000 ether, 14 days, 25);

        UniversityModel.configure(org);

        // Relaying votes and forwarding is free for the forwarder's callers only if the relayer is exempt.
        gas.setExemption(address(forwarder), true, 0, 0, 0);

        rules.configureRule(
            UniversityModel.APPROVE_REGULATION,
            TokenStructureVotingRules.RuleConfig({
                exists: true,
                restrictTargets: true,
                restrictSelectors: true,
                votingPeriod: 3 days,
                quorumBps: 6667,
                approvalThresholdBps: 5001,
                minimumProposerWeight: 1
            })
        );
        rules.setVotingDelay(UniversityModel.APPROVE_REGULATION, 1 days);

        vm.stopBroadcast();

        console2.log("forwarder", address(forwarder));
        console2.log("org", address(org));
        console2.log("hierarchyVoting", address(voting));
        console2.log("rules", address(rules));
        console2.log("elections", address(elections));
        console2.log("gasExemptionRegistry", address(gas));
        console2.log("validatorRegistry", address(validators));
        console2.log("next: hand DEFAULT_ADMIN_ROLE / ownership to the governance executor after enrolment");
    }
}
