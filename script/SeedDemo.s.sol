// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {IHierarchyVotingRules} from "../contracts/interfaces/IHierarchyVotingRules.sol";
import {MultiRoundElection} from "../contracts/elections/MultiRoundElection.sol";
import {IHierarchyTokenStructureSnapshots} from "../contracts/interfaces/IHierarchyTokenStructureSnapshots.sol";
import {RecordRegistry} from "../contracts/modules/RecordRegistry.sol";
import {UniversityModel} from "../contracts/examples/university/UniversityModel.sol";

/// @notice DEVNET ONLY. Fills a fresh deployment with demo people, a council proposal, a rector election and a
/// record, using anvil's well-known development keys. Never run it against a real network.
/// Run after DeployUniversity, in two steps so that snapshots (previous block) see the enrolment:
///   forge script script/SeedDemo.s.sol --sig "people()" --rpc-url http://127.0.0.1:8545 --broadcast
///   forge script script/SeedDemo.s.sol --sig "activity()" --rpc-url http://127.0.0.1:8545 --broadcast
contract SeedDemo is Script {
    uint256 internal constant ADMIN_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 internal constant ACADEMIC1_KEY = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;

    bytes32 internal constant UNI = UniversityModel.UNIVERSITY;
    bytes32 internal constant COUNCIL = UniversityModel.ACADEMIC_COUNCIL;

    function _json() internal view returns (string memory) {
        return vm.readFile(string.concat("deployments/", vm.toString(block.chainid), ".json"));
    }

    function people() external {
        OrgStructure org = OrgStructure(vm.parseJsonAddress(_json(), ".orgStructure"));
        address[6] memory p = [
            vm.addr(ACADEMIC1_KEY),
            0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC,
            0x90F79bf6EB2c4f870365E785982E1f101E93b906,
            0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65,
            0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc,
            0x976EA74026E726554dB657fA54763abd0C3a0aa9
        ];
        vm.startBroadcast(ADMIN_KEY);
        org.setMember(UNI, p[0], UniversityModel.ACADEMIC_STAFF);
        org.setMember(UNI, p[1], UniversityModel.ACADEMIC_STAFF);
        org.setMember(UNI, p[2], UniversityModel.ACADEMIC_STAFF);
        org.setMember(UNI, p[3], UniversityModel.OTHER_STAFF);
        org.setMember(UNI, p[4], UniversityModel.STUDENT);
        org.setMember(UNI, p[5], UniversityModel.STUDENT);
        org.setMember(COUNCIL, p[0], UniversityModel.ACADEMIC_STAFF);
        org.setMember(COUNCIL, p[1], UniversityModel.ACADEMIC_STAFF);
        org.setMember(COUNCIL, p[4], UniversityModel.STUDENT);
        vm.stopBroadcast();
        console2.log("enrolled demo people");
    }

    function activity() external {
        string memory json = _json();
        address org = vm.parseJsonAddress(json, ".orgStructure");
        HierarchyVoting voting = HierarchyVoting(payable(vm.parseJsonAddress(json, ".hierarchyVoting")));
        address rules = vm.parseJsonAddress(json, ".votingRules");
        MultiRoundElection elections = MultiRoundElection(vm.parseJsonAddress(json, ".elections"));
        RecordRegistry records = RecordRegistry(vm.parseJsonAddress(json, ".records"));

        vm.startBroadcast(ADMIN_KEY);
        bytes32 minutesType = UniversityModel.RECORD_MINUTES;
        records.grantRole(records.issuerRole(minutesType), vm.addr(ADMIN_KEY));
        records.issue(minutesType, COUNCIL, keccak256("Minutes of the academic council, meeting 1"), "ipfs://demo-minutes-1", 0, 0);

        address[] memory candidates = new address[](2);
        candidates[0] = 0x14dC79964da2C08b23698B3D3cc7Ca32193d9955;
        candidates[1] = 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f;
        elections.createElection(
            MultiRoundElection.Config({
                electorate: IHierarchyTokenStructureSnapshots(org),
                contextId: UNI,
                mode: MultiRoundElection.Mode.Open,
                start: uint64(block.timestamp + 60),
                votingDuration: 7 days,
                revealDuration: 0,
                runoffDelay: 7 days,
                turnoutBps: 5000,
                round1Bps: 5000,
                runoffBps: 5000
            }),
            candidates,
            "Rector election (demo)"
        );
        elections.createElection(
            MultiRoundElection.Config({
                electorate: IHierarchyTokenStructureSnapshots(org),
                contextId: UNI,
                mode: MultiRoundElection.Mode.CommitReveal,
                start: uint64(block.timestamp + 60),
                votingDuration: 3 days,
                revealDuration: 2 days,
                runoffDelay: 7 days,
                turnoutBps: 5000,
                round1Bps: 5000,
                runoffBps: 5000
            }),
            candidates,
            "Student parliament head (demo, secret ballot)"
        );
        vm.stopBroadcast();

        vm.startBroadcast(ACADEMIC1_KEY);
        address[] memory targets = new address[](1);
        targets[0] = address(records);
        uint256[] memory values = new uint256[](1);
        bytes[] memory calldatas = new bytes[](1);
        calldatas[0] = abi.encodeCall(
            RecordRegistry.issue,
            (UniversityModel.RECORD_REGULATION, UNI, keccak256("Regulation on electronic voting"), "ipfs://demo-regulation", 0, 0)
        );
        voting.propose(
            HierarchyVoting.ProposeInput({
                structure: org,
                rules: IHierarchyVotingRules(rules),
                contextId: COUNCIL,
                actionId: UniversityModel.APPROVE_REGULATION,
                targets: targets,
                values: values,
                calldatas: calldatas,
                description: "Adopt the regulation on electronic voting"
            })
        );
        vm.stopBroadcast();
        console2.log("seeded demo activity");
    }
}
