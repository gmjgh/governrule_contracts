// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC2771Forwarder} from "@openzeppelin/contracts/metatx/ERC2771Forwarder.sol";
import {ModuleRegistry} from "../contracts/core/ModuleRegistry.sol";
import {OrgStructure} from "../contracts/structure/OrgStructure.sol";
import {HierarchyVoting} from "../contracts/HierarchyVoting.sol";
import {TokenStructureVotingRules} from "../contracts/rules/TokenStructureVotingRules.sol";
import {IHierarchyTokenStructure} from "../contracts/interfaces/IHierarchyTokenStructure.sol";
import {MultiRoundElection} from "../contracts/elections/MultiRoundElection.sol";
import {RecordRegistry} from "../contracts/modules/RecordRegistry.sol";
import {MandateRegistry} from "../contracts/modules/MandateRegistry.sol";
import {IdentityRegistry} from "../contracts/modules/IdentityRegistry.sol";
import {UCreditTreasury} from "../contracts/modules/UCreditTreasury.sol";
import {HistoryIndex} from "../contracts/core/HistoryIndex.sol";
import {CryptoSchemeRegistry} from "../contracts/crypto/CryptoSchemeRegistry.sol";
import {StarkBallotVerifier} from "../contracts/crypto/StarkBallotVerifier.sol";
import {EncryptedElection} from "../contracts/elections/EncryptedElection.sol";
import {TrusteeComplaints} from "../contracts/elections/TrusteeComplaints.sol";
import {AnonymousBallots} from "../contracts/elections/AnonymousBallots.sol";
import {GasExemptionRegistry} from "../contracts/chain/GasExemptionRegistry.sol";
import {ValidatorRegistry} from "../contracts/chain/ValidatorRegistry.sol";
import {UniversityModel} from "../contracts/examples/university/UniversityModel.sol";

/// @notice Deploys the framework with the reference university model on Universitas (or anvil).
/// Run: forge script script/DeployUniversity.s.sol --rpc-url $RPC --broadcast --gas-estimate-multiplier 200 --private-key $KEY
contract DeployUniversity is Script {
    ERC2771Forwarder internal forwarder;
    ModuleRegistry internal modules;
    OrgStructure internal org;
    HierarchyVoting internal voting;
    TokenStructureVotingRules internal rules;
    MultiRoundElection internal elections;
    RecordRegistry internal records;
    MandateRegistry internal mandates;
    IdentityRegistry internal identity;
    UCreditTreasury internal treasury;
    HistoryIndex internal history;
    CryptoSchemeRegistry internal cryptoSchemes;
    EncryptedElection internal encryptedElections;
    TrusteeComplaints internal trusteeComplaints;
    AnonymousBallots internal anonymousBallots;
    GasExemptionRegistry internal gas;
    ValidatorRegistry internal validators;

    function run() external {
        address admin = msg.sender;
        vm.startBroadcast();
        _deployCore(admin);
        _deployModules(admin);
        _deployHistoryAndTreasury(admin);
        _deployEncryptedElections(admin);
        _register();
        _configure();
        _configureHistoryAndTreasury();
        _configureEncryptedElections();
        vm.stopBroadcast();
        _log();
        _write();
    }

    /// @dev Writes deployments/<chainId>.json, which the SDK, API, MCP server and web app read.
    function _write() internal {
        string memory k = "deployment";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeUint(k, "deployedAtBlock", block.number);
        vm.serializeAddress(k, "moduleRegistry", address(modules));
        vm.serializeAddress(k, "forwarder", address(forwarder));
        vm.serializeAddress(k, "orgStructure", address(org));
        vm.serializeAddress(k, "hierarchyVoting", address(voting));
        vm.serializeAddress(k, "votingRules", address(rules));
        vm.serializeAddress(k, "elections", address(elections));
        vm.serializeAddress(k, "records", address(records));
        vm.serializeAddress(k, "mandates", address(mandates));
        vm.serializeAddress(k, "identity", address(identity));
        vm.serializeAddress(k, "history", address(history));
        vm.serializeAddress(k, "treasury", address(treasury));
        vm.serializeAddress(k, "cryptoSchemes", address(cryptoSchemes));
        vm.serializeAddress(k, "encryptedElections", address(encryptedElections));
        vm.serializeAddress(k, "trusteeComplaints", address(trusteeComplaints));
        vm.serializeAddress(k, "anonymousBallots", address(anonymousBallots));
        vm.serializeAddress(k, "gasExemptionRegistry", address(gas));
        string memory json = vm.serializeAddress(k, "validatorRegistry", address(validators));
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".json"));
    }

    function _deployCore(address admin) internal {
        forwarder = new ERC2771Forwarder("UniversitasForwarder");
        modules =
            ModuleRegistry(_proxy(address(new ModuleRegistry()), abi.encodeCall(ModuleRegistry.initialize, (admin))));
        org = OrgStructure(_proxy(address(new OrgStructure()), abi.encodeCall(OrgStructure.initialize, (admin))));
        voting = HierarchyVoting(
            payable(_proxy(
                    address(new HierarchyVoting(address(forwarder))),
                    abi.encodeCall(HierarchyVoting.initialize, (admin))
                ))
        );
        rules = new TokenStructureVotingRules(IHierarchyTokenStructure(address(org)), admin);
        voting.setRulesApproved(address(org), address(rules), true);
    }

    function _deployModules(address admin) internal {
        elections = MultiRoundElection(
            _proxy(
                address(new MultiRoundElection(address(forwarder))),
                abi.encodeCall(MultiRoundElection.initialize, (admin))
            )
        );
        records =
            RecordRegistry(_proxy(address(new RecordRegistry()), abi.encodeCall(RecordRegistry.initialize, (admin))));
        mandates = MandateRegistry(
            _proxy(address(new MandateRegistry()), abi.encodeCall(MandateRegistry.initialize, (admin)))
        );
        identity = IdentityRegistry(
            _proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (admin)))
        );
        // The Universitas client reads only the registry predeployed in its genesis (`gasexemptionregistry`), so on
        // that chain the script uses it; its genesis owner key must run this script. Elsewhere it deploys one.
        if (block.chainid == UNIVERSITAS_CHAIN_ID) {
            gas = GasExemptionRegistry(vm.envOr("GAS_EXEMPTION_REGISTRY", GENESIS_GAS_EXEMPTION_REGISTRY));
            require(gas.owner() == admin, "run with the owner key of the genesis gas-exemption registry");
        } else {
            gas = new GasExemptionRegistry(admin, 60_000_000, 2_000_000_000, 7_200);
        }
        address[] memory initialValidators = new address[](1);
        initialValidators[0] = admin;
        validators = new ValidatorRegistry(admin, initialValidators, 1_000 ether, 14 days, 25);
    }

    function _register() internal {
        modules.setModule(keccak256("structure"), address(org), "structure", "");
        modules.setModule(keccak256("voting"), address(voting), "voting", "");
        modules.setModule(keccak256("voting.rules.default"), address(rules), "voting-rules", "");
        modules.setModule(keccak256("elections"), address(elections), "elections", "");
        modules.setModule(keccak256("records"), address(records), "records", "");
        modules.setModule(keccak256("mandates"), address(mandates), "mandates", "");
        modules.setModule(keccak256("identity"), address(identity), "identity", "");
        modules.setModule(keccak256("history"), address(history), "history", "");
        modules.setModule(keccak256("treasury"), address(treasury), "treasury", "");
        modules.setModule(keccak256("crypto.schemes"), address(cryptoSchemes), "crypto", "");
        modules.setModule(keccak256("elections.encrypted"), address(encryptedElections), "elections-encrypted", "");
        modules.setModule(keccak256("chain.gas-exemptions"), address(gas), "chain", "");
        modules.setModule(keccak256("chain.validators"), address(validators), "chain", "");
    }

    /// The council size below which treasury grants and regulations cannot be proposed: 15 on Universitas (set
    /// MIN_COUNCIL_MEMBERS to the real council's size), 3 on a devnet whose demo council has 3 members.
    function _minCouncilMembers() internal view returns (uint256) {
        return vm.envOr("MIN_COUNCIL_MEMBERS", block.chainid == UNIVERSITAS_CHAIN_ID ? uint256(15) : uint256(3));
    }

    function _configure() internal {
        UniversityModel.configure(org);
        UniversityModel.configureMandates(mandates);
        // The chain's rule looks at the transaction's sender, so the relayer account is what must be exempt, with a
        // per-block quota large enough for proven ballots (about 25M gas each, mostly the proof check and calldata).
        // DEVNET default: the API tests' relayer key. Set RELAYER_ADDRESS for any real network.
        gas.setExemption(vm.envOr("RELAYER_ADDRESS", address(0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC)), true, 60_000_000, 0, 0);
        identity.setProvider(keccak256("identity.university-sso"), "university-sso", true, 365 days);
        identity.setProvider(keccak256("identity.diia"), "diia", true, 365 days);
        identity.setProvider(keccak256("identity.email"), "email", true, 180 days);
        identity.setProvider(keccak256("identity.university-key"), "university-key", true, 0);
        identity.grantRole(identity.VERIFIER_ROLE(), msg.sender); // replace with the API's verifier key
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
        // University-wide regulations are adopted by the academic council only (the statute's rule), never by a
        // smaller unit whose own members would set the quorum.
        rules.setActionContext(UniversityModel.APPROVE_REGULATION, UniversityModel.ACADEMIC_COUNCIL, true);
        // and only once the council is mostly enrolled, not by its first members alone (adjust to the real size)
        rules.setMinimumMembers(UniversityModel.APPROVE_REGULATION, _minCouncilMembers());
        // A passed regulation is written to the record log by the voting engine itself.
        records.grantRole(records.issuerRole(UniversityModel.RECORD_REGULATION), address(voting));
        rules.setActionTarget(UniversityModel.APPROVE_REGULATION, address(records), true);
        rules.setActionTargetSelector(
            UniversityModel.APPROVE_REGULATION, address(records), RecordRegistry.issue.selector, true
        );
    }

    /// @dev The on-chain history index and the uCredit treasury.
    function _deployHistoryAndTreasury(address admin) internal {
        history = HistoryIndex(_proxy(address(new HistoryIndex()), abi.encodeCall(HistoryIndex.initialize, (admin))));
        treasury = UCreditTreasury(
            payable(_proxy(
                    address(new UCreditTreasury(address(forwarder))),
                    abi.encodeCall(UCreditTreasury.initialize, (admin, identity))
                ))
        );
    }

    function _configureHistoryAndTreasury() internal {
        bytes32 writer = history.WRITER_ROLE();
        history.grantRole(writer, address(voting));
        history.grantRole(writer, address(elections));
        history.grantRole(writer, address(records));
        history.grantRole(writer, address(mandates));
        history.grantRole(writer, address(identity));
        history.grantRole(writer, address(treasury));
        // Individual votes are the busiest events: file them only under the voter, to keep each vote cheap.
        history.setLean(keccak256("vote.cast"), true);
        history.setLean(keccak256("election.voted"), true);
        history.setLean(keccak256("election.committed"), true);
        voting.setHistoryIndex(address(history));
        elections.setHistoryIndex(address(history));
        records.setHistoryIndex(address(history));
        mandates.setHistoryIndex(address(history));
        identity.setHistoryIndex(address(history));
        treasury.setHistoryIndex(address(history));

        // Monthly allowance: people verified by university SSO or Diia (not email alone) can claim
        // 100 uCredit a month, up to 1,000,000 uCredit a month in total. Governance can change both.
        treasury.setAllowanceProvider(keccak256("identity.university-sso"), true);
        treasury.setAllowanceProvider(keccak256("identity.diia"), true);
        treasury.configureAllowance(
            UCreditTreasury.AllowanceConfig({
                enabled: true,
                amountPerPeriod: 100 ether,
                budgetPerPeriod: 1_000_000 ether,
                periodSeconds: 30 days,
                startsAt: uint64(block.timestamp)
            })
        );
        // Grants to app builders are decided by vote: the voting engine may call treasury.grant.
        treasury.grantRole(treasury.GRANTER_ROLE(), address(voting));
        bytes32 grantAction = keccak256("action.treasury-grant");
        rules.configureRule(
            grantAction,
            TokenStructureVotingRules.RuleConfig({
                exists: true,
                restrictTargets: true,
                restrictSelectors: true,
                votingPeriod: 7 days,
                quorumBps: 5001,
                approvalThresholdBps: 5001,
                minimumProposerWeight: 1
            })
        );
        // Treasury grants are decided by the academic council for the whole university.
        rules.setActionContext(grantAction, UniversityModel.ACADEMIC_COUNCIL, true);
        rules.setMinimumMembers(grantAction, _minCouncilMembers());
        rules.setActionTarget(grantAction, address(treasury), true);
        rules.setActionTargetSelector(grantAction, address(treasury), UCreditTreasury.grant.selector, true);

        // On Universitas the genesis file funds the treasury. On a devnet, send part of the deployer's balance.
        uint256 fund = vm.envOr("TREASURY_FUND_WEI", uint256(1_000 ether));
        if (fund > 0 && msg.sender.balance > fund + 10 ether) {
            (bool ok,) = address(treasury).call{value: fund}("");
            require(ok, "fund treasury");
        }
    }

    /// @dev Post-quantum encrypted elections and the registry of ballot encryption schemes.
    function _deployEncryptedElections(address admin) internal {
        cryptoSchemes = CryptoSchemeRegistry(
            _proxy(address(new CryptoSchemeRegistry()), abi.encodeCall(CryptoSchemeRegistry.initialize, (admin)))
        );
        encryptedElections = EncryptedElection(
            _proxy(
                address(new EncryptedElection(address(forwarder))),
                abi.encodeCall(EncryptedElection.initialize, (admin, cryptoSchemes))
            )
        );
    }

    uint256 internal constant UNIVERSITAS_CHAIN_ID = 72028;
    address internal constant GENESIS_GAS_EXEMPTION_REGISTRY = 0x0000000000000000000000000000000000E7e000;
    // The 48-byte parameter block of lwe-regev-v1:n4096-goldilocks (paramsBytes in the pqballot package).
    bytes internal constant N4096_GOLDILOCKS_PARAMS =
        hex"0010000001000000150000002800000001000000ffffffff000000000000000000001000000000000000000000000000";

    /// @dev paramsHash values come from @universitas/pqballot (listSchemes); a package test checks they match.
    function _configureEncryptedElections() internal {
        cryptoSchemes.addScheme(
            "lwe-regev-v1:n4096-q100",
            0x49337752e30bd93dff8d616d3a28a2d91dfae19efc4828c4ea2f3806ac647fb8,
            address(0),
            "docs/encrypted-ballot-spec.md"
        );
        cryptoSchemes.addScheme(
            "hybrid(lwe-regev-v1:n4096-q100+lwe-regev-v1:n4096-goldilocks)",
            0xb705e9aaa0ea82e53a25d2b6b2e520356a7497e749baa6a88b83fb68bab68d45,
            address(0),
            "docs/encrypted-ballot-spec.md"
        );
        // Ballots of this scheme carry a zero-knowledge validity proof (crates/pqballot-stark). On Universitas the
        // fork's ballot-proof precompile checks it in consensus, through StarkBallotVerifier; on other chains the
        // relayer and the tally check it (BALLOT_PROOF_PRECOMPILE=true forces the on-chain verifier).
        address proofVerifier;
        if (vm.envOr("BALLOT_PROOF_PRECOMPILE", block.chainid == UNIVERSITAS_CHAIN_ID)) {
            proofVerifier = address(new StarkBallotVerifier(N4096_GOLDILOCKS_PARAMS, address(0)));
            console2.log("starkBallotVerifier", proofVerifier);
        }
        cryptoSchemes.addScheme(
            "lwe-regev-v1:n4096-goldilocks",
            0x55159ebc3289fdcece2646edc36c9cddeec3b299359604e2e536be88d8259924,
            proofVerifier,
            "docs/encrypted-ballot-spec.md#13"
        );
        if (block.chainid == 31337) {
            cryptoSchemes.addScheme(
                "lwe-regev-v1:dev-goldilocks-n64",
                0x92feb854cadb05f7a92b29ff6ef632fcbded2782084bba3ebff9091fb3de630b,
                address(0),
                "INSECURE test parameters"
            );
            // Test-only schemes, fast enough for the devnet; never registered on a real network.
            cryptoSchemes.addScheme(
                "lwe-regev-v1:dev-n128",
                0xb8d5c2e60a7e591cfbcd415c7ceff54bc849cf6d0a887d5efb972291ac54fb73,
                address(0),
                "INSECURE test parameters"
            );
            cryptoSchemes.addScheme(
                "hybrid(lwe-regev-v1:dev-n128+lwe-regev-v1:dev-n96)",
                0x5f0eab5febadc441a39563da966019037bcf458023999a05d2039b2e00085689,
                address(0),
                "INSECURE test parameters"
            );
        }
        history.grantRole(history.WRITER_ROLE(), address(encryptedElections));
        encryptedElections.setHistoryIndex(address(history));
        // complaints about dealers end a k-of-m setup naming who was at fault (spec section 17)
        trusteeComplaints = new TrusteeComplaints(encryptedElections, address(forwarder));
        encryptedElections.grantRole(encryptedElections.COMPLAINTS_ROLE(), address(trusteeComplaints));
        // hidden-weight elections (spec section 19); on Universitas the voter trees hash with the Poseidon2 precompile
        address poseidon2 = vm.envOr("POSEIDON2_PRECOMPILE", block.chainid == UNIVERSITAS_CHAIN_ID) ? address(0xBA15) : address(0);
        anonymousBallots = new AnonymousBallots(encryptedElections, address(forwarder), poseidon2);
        encryptedElections.grantRole(encryptedElections.ORGANISER_ROLE(), address(anonymousBallots));
        encryptedElections.grantRole(encryptedElections.ANONYMOUS_ROLE(), address(anonymousBallots));
    }

    function _log() internal view {
        console2.log("moduleRegistry", address(modules));
        console2.log("forwarder", address(forwarder));
        console2.log("org", address(org));
        console2.log("hierarchyVoting", address(voting));
        console2.log("elections", address(elections));
        console2.log("records", address(records));
        console2.log("mandates", address(mandates));
        console2.log("identity", address(identity));
        console2.log("history", address(history));
        console2.log("treasury", address(treasury));
        console2.log("cryptoSchemes", address(cryptoSchemes));
        console2.log("encryptedElections", address(encryptedElections));
        console2.log("trusteeComplaints", address(trusteeComplaints));
        console2.log("anonymousBallots", address(anonymousBallots));
        console2.log("gasExemptionRegistry", address(gas));
        console2.log("validatorRegistry", address(validators));
        console2.log("next: enrol members, then hand admin and upgrader roles to the governance executor");
        console2.log("      and gas-exemption ownership: gas.transferOwnership(hierarchyVoting)");
    }

    function _proxy(address implementation, bytes memory init) internal returns (address) {
        return address(new ERC1967Proxy(implementation, init));
    }
}
