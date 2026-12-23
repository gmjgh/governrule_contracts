# Governance NFT Contracts

Solidity `^0.8.26` contracts built around OpenZeppelin Contracts v5.x. They are the contract layer of the
Universitas chain: a governing and ruling set of contracts for any organisation, with a multi-institute technical
university as the worked example and an army hierarchy as a second example.

## Build and test

```bash
npm ci
git clone --depth 1 https://github.com/foundry-rs/forge-std lib/forge-std
forge build
forge test
```

Local deployment of the university example (anvil or a Universitas node):

```bash
forge script script/DeployUniversity.s.sol --rpc-url $RPC --broadcast --gas-estimate-multiplier 200 --private-key $KEY
```

## Layout

| Path | What it holds |
| --- | --- |
| `contracts/core/ModuleRegistry.sol` | Table of contents of the organisation: which module does what, with versions; APIs and MCP servers discover the system here |
| `contracts/core/GovernedUpgradeable.sol` | Base for modules: roles plus UUPS upgrades that governance controls |
| `contracts/modules/RecordRegistry.sol` | Append-only log of decisions, orders, minutes, diplomas: content hash, URI, issuer, co-signers, amendments, revocations |
| `contracts/modules/MandateRegistry.sol` | Who holds which office, where and when, with term lengths and term limits |
| `contracts/HierarchyVoting.sol` | Generic propose / vote / execute engine with voting delay, EIP-712 ballots (`castVoteBySig`) and an ERC-2771 trusted forwarder for gasless use |
| `contracts/rules/TokenStructureVotingRules.sol` | Configurable rulebook; reads membership at the proposal snapshot when the structure supports it |
| `contracts/structure/OrgStructure.sol` | Generic organisation tree with checkpointed membership, membership groups and group quotas (for example 75 / 10 / 15) |
| `contracts/elections/MultiRoundElection.sol` | Candidate elections: turnout check, round 1 against the whole electorate, runoff of the top two against votes cast, open or commit-reveal ballots |
| `contracts/chain/GasExemptionRegistry.sol` | Accounts that may transact at gas price 0 on Universitas; read by the Besu fork |
| `contracts/chain/ValidatorRegistry.sol` | Open validator applications with a stake in native uCredit, admitted by vote; `getValidators()` for QBFT contract-based validator selection |
| `contracts/examples/university/` | Reference university model (units, groups, quotas, actions) |
| `contracts/examples/army/` | Army ranks, rules, bureaucracy and document registries |
| `script/DeployUniversity.s.sol` | Deploys the whole university example |

The framework is not only for voting: structure, records, mandates and any future module (budgets, permissions,
procurement) are separate contracts behind upgradeable proxies. A decision taken through `HierarchyVoting` can call any
module its rules allow, including upgrading modules or the voting engine itself. `GasExemptionRegistry` and
`ValidatorRegistry` are deliberately not upgradeable, because the chain client reads them directly; they are replaced
through a chain configuration change instead.

uCredit is the chain's native coin (like ETH), defined in the Universitas genesis file, not a token contract.

`contracts/GovernanceSuiteRemix.sol` is the older flattened copy for Remix and does not include the changes above yet.

## Contracts

- `MasterAccessNFT`: ERC-721 + `ERC721Votes` master access tokens. The owner or the configured governor can add supported governance structures, mint global master tokens, and mint structure-scoped master tokens.
- `MasterGovernor`: OpenZeppelin Governor using the master NFTs as voting power.
- `HierarchyVoting`: reusable proposal/vote/execute contract for hierarchy-aware token structures. Constructor takes the trusted forwarder (`address(0)` for none).
- `IHierarchyVotingRules`: rule interface used by each hierarchy to define proposer eligibility, voter eligibility, voting power, quorum, approval threshold, and voting period.
- `TokenStructureVotingRules`: configurable generic rules for any token structure implementing `IHierarchyTokenStructure`.
- `UkrainianArmyRanks`: a scoped governance structure whose top ranks are assigned by eligible master-token holders. Officers can assign lower ranks. Rank NFTs are non-transferable credentials.
- `ArmyHierarchyVotingRules`: Ukrainian army rulebook. Soldiers can vote within a direct-officer context to revoke that officer. Army rank holders can vote at the whole-structure context to mint or burn master access NFTs for that army structure.
- `ArmyBureaucracy`: unit registry, acting appointments, service-status records, staff-file routing, and property custody ledgers for everyday command and administrative workflows.
- `ArmyDocuments`: hash/URI registries for identity documents, certificates, reports, orders, combat logs, handover acts, invoices, legal documents, and awards. Each contract enforces its own rank-based rules.

## Suggested Deployment Flow

1. Deploy `MasterAccessNFT(initialOwner)`.
2. Deploy `MasterGovernor(masterAccess, votingDelay, votingPeriod, proposalThreshold, quorumNumerator)`.
3. Call `masterAccess.setGovernor(governor)`.
4. Deploy `UkrainianArmyRanks(masterAccess, initialOwner)`.
5. Deploy `HierarchyVoting(trustedForwarder)`.
6. Call `masterAccess.setGovernanceExecutor(hierarchyVoting, true)` if hierarchy votes should mint/burn master NFTs.
7. Call `armyRanks.setGovernanceExecutor(hierarchyVoting, true)` if hierarchy votes should assign/revoke army ranks.
8. Deploy `ArmyHierarchyVotingRules(armyRanks, masterAccess, initialOwner)`.
9. Call `masterAccess.addSupportedStructure(armyRanks, "Ukrainian Army", metadataURI)`.
10. Mint either global master tokens or army-scoped master tokens.
11. Master-token holders delegate their vote power before OpenZeppelin governor votes.
12. Deploy any document contracts with `UkrainianArmyRanks` as their rank source.

## Hierarchy Voting Examples

- Fire a direct officer: propose through `HierarchyVoting` with `structure = armyRanks`, `rules = ArmyHierarchyVotingRules`, `actionId = ACTION_FIRE_DIRECT_OFFICER`, `contextId = bytes32(officerRankTokenId)`, and a single call to `armyRanks.revokeRank(officerRankTokenId)`.
- Add an army-scoped master holder: use `ACTION_ADD_MASTER_HOLDER` and a single call to `masterAccess.mint(holder, false, scopes, uri)`.
- Remove a master holder: use `ACTION_REMOVE_MASTER_HOLDER` and a single call to `masterAccess.burn(masterTokenId)`.

## Army Bureaucracy Features

- Unit rosters with parent units, commanders, clerks, role assignments, and active/inactive status.
- Acting appointments for temporary authority with expiry and a hashed authority document.
- Service status records for leave, medical, training, detachment, suspension, missing, and discharge states.
- Routed staff files with responsible officers, deadlines, classification labels, acknowledgements, endorsements, returns, approvals, rejections, and archive state.
- Property book custody records with two-step transfer acceptance and write-off authority.

## Security Notes

- `HierarchyVoting` snapshots army voting eligibility at the previous block, then revalidates proposal calldata before execution.
- For generic `TokenStructureVotingRules`, enable both `restrictTargets` and `restrictSelectors` for privileged actions.
- List the units in which each action may be proposed with `setActionContext(actionId, unitId, true)`. An action with
  no unit listed can be proposed nowhere (unless `setActionAnyContext` is set for it), because quorum and weights
  are those of the unit the proposer chooses: otherwise the only member of a small unit could pass an action meant
  for the whole organisation.
- Only allow `HierarchyVoting` as a governance executor after the relevant rule contracts are deployed and configured.
- Army votes can add only single-scope army master tokens and can remove only non-global master tokens scoped solely to the army structure.

Keep sensitive military, personal, medical, financial, and legal content off-chain. Store only hashes and URIs that point to controlled storage.
