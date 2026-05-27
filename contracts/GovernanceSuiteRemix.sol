// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Flattened project contracts for Remix.
// OpenZeppelin Contracts v5.x imports are intentionally kept as package imports.

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC721Votes} from "@openzeppelin/contracts/token/ERC721/extensions/ERC721Votes.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Governor} from "@openzeppelin/contracts/governance/Governor.sol";
import {GovernorCountingSimple} from "@openzeppelin/contracts/governance/extensions/GovernorCountingSimple.sol";
import {GovernorSettings} from "@openzeppelin/contracts/governance/extensions/GovernorSettings.sol";
import {GovernorVotes} from "@openzeppelin/contracts/governance/extensions/GovernorVotes.sol";
import {GovernorVotesQuorumFraction} from "@openzeppelin/contracts/governance/extensions/GovernorVotesQuorumFraction.sol";
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";

// -----------------------------------------------------------------------------
// Source: contracts/interfaces/IMasterAccessNFT.sol
// -----------------------------------------------------------------------------

interface IMasterAccessNFT {
    function isSupportedStructure(address structure) external view returns (bool);
    function canGovern(address account, address structure) external view returns (bool);
    function tokenCanGovern(uint256 tokenId, address structure) external view returns (bool);
}

// -----------------------------------------------------------------------------
// Source: contracts/interfaces/IHierarchyVotingRules.sol
// -----------------------------------------------------------------------------

interface IHierarchyVotingRules {
    struct ProposalValidation {
        address proposer;
        address structure;
        bytes32 contextId;
        bytes32 actionId;
        address[] targets;
        uint256[] values;
        bytes[] calldatas;
    }

    function votingPeriod(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint64);

    function approvalThresholdBps(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256);

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256);

    function validateProposal(ProposalValidation calldata proposal) external view returns (bool);

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (bool);

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (uint256);
}

// -----------------------------------------------------------------------------
// Source: contracts/interfaces/IHierarchyTokenStructure.sol
// -----------------------------------------------------------------------------

interface IHierarchyTokenStructure {
    function hasMember(address account, bytes32 contextId) external view returns (bool);
    function memberVotingWeight(address account, bytes32 contextId) external view returns (uint256);
    function memberCount(bytes32 contextId) external view returns (uint256);
    function totalVotingWeight(bytes32 contextId) external view returns (uint256);
}

// -----------------------------------------------------------------------------
// Source: contracts/MasterAccessNFT.sol
// -----------------------------------------------------------------------------

contract MasterAccessNFT is ERC721, ERC721Votes, Ownable, IMasterAccessNFT {
    struct SupportedStructure {
        bool exists;
        bool active;
        string name;
        string metadataURI;
    }

    uint256 private _nextTokenId = 1;

    address public governor;
    mapping(address executor => bool) public isGovernanceExecutor;
    address[] private _structureList;

    mapping(address structure => SupportedStructure) private _supportedStructures;
    mapping(uint256 tokenId => bool) public hasGlobalScope;
    mapping(uint256 tokenId => string) private _tokenURIs;
    mapping(uint256 tokenId => address[]) private _tokenScopes;
    mapping(uint256 tokenId => mapping(address structure => bool)) public tokenHasScope;
    mapping(address account => uint256) private _globalAccessBalance;
    mapping(address account => mapping(address structure => uint256)) private _structureAccessBalance;

    event GovernorSet(address indexed governor);
    event GovernanceExecutorSet(address indexed executor, bool allowed);
    event StructureAdded(address indexed structure, string name, string metadataURI);
    event StructureStatusChanged(address indexed structure, bool active);
    event StructureMetadataChanged(address indexed structure, string name, string metadataURI);
    event MasterTokenMinted(uint256 indexed tokenId, address indexed to, bool globalScope, string tokenURI_);
    event MasterTokenGlobalScopeSet(uint256 indexed tokenId, bool globalScope);
    event MasterTokenScopeAdded(uint256 indexed tokenId, address indexed structure);
    event MasterTokenScopeRemoved(uint256 indexed tokenId, address indexed structure);

    error NotOwnerOrGovernor();
    error UnsupportedStructure(address structure);
    error StructureAlreadySupported(address structure);
    error StructureNotScoped(uint256 tokenId, address structure);
    error ZeroAddress();

    constructor(address initialOwner)
        ERC721("Master Governance Access", "MGA")
        EIP712("Master Governance Access", "1")
        Ownable(initialOwner)
    {}

    modifier onlyOwnerOrGovernor() {
        if (msg.sender != owner() && msg.sender != governor && !isGovernanceExecutor[msg.sender]) {
            revert NotOwnerOrGovernor();
        }
        _;
    }

    function setGovernor(address newGovernor) external onlyOwner {
        governor = newGovernor;
        emit GovernorSet(newGovernor);
    }

    function setGovernanceExecutor(address executor, bool allowed) external onlyOwner {
        isGovernanceExecutor[executor] = allowed;
        emit GovernanceExecutorSet(executor, allowed);
    }

    function addSupportedStructure(
        address structure,
        string calldata name,
        string calldata metadataURI
    ) external onlyOwnerOrGovernor {
        if (structure == address(0)) revert ZeroAddress();
        if (_supportedStructures[structure].exists) revert StructureAlreadySupported(structure);

        _supportedStructures[structure] = SupportedStructure({
            exists: true,
            active: true,
            name: name,
            metadataURI: metadataURI
        });
        _structureList.push(structure);

        emit StructureAdded(structure, name, metadataURI);
    }

    function setStructureStatus(address structure, bool active) external onlyOwnerOrGovernor {
        _requireSupported(structure);
        _supportedStructures[structure].active = active;
        emit StructureStatusChanged(structure, active);
    }

    function setStructureMetadata(
        address structure,
        string calldata name,
        string calldata metadataURI
    ) external onlyOwnerOrGovernor {
        _requireSupported(structure);
        SupportedStructure storage info = _supportedStructures[structure];
        info.name = name;
        info.metadataURI = metadataURI;
        emit StructureMetadataChanged(structure, name, metadataURI);
    }

    function mint(
        address to,
        bool globalScope,
        address[] calldata scopes,
        string calldata tokenURI_
    ) external onlyOwnerOrGovernor returns (uint256 tokenId) {
        if (to == address(0)) revert ZeroAddress();

        tokenId = _nextTokenId++;
        hasGlobalScope[tokenId] = globalScope;
        _tokenURIs[tokenId] = tokenURI_;

        for (uint256 i = 0; i < scopes.length; ++i) {
            if (_addScopeWithoutBalanceUpdate(tokenId, scopes[i])) {
                emit MasterTokenScopeAdded(tokenId, scopes[i]);
            }
        }

        _safeMint(to, tokenId);
        emit MasterTokenMinted(tokenId, to, globalScope, tokenURI_);
    }

    function setTokenGlobalScope(uint256 tokenId, bool globalScope) external onlyOwnerOrGovernor {
        address holder = _requireOwned(tokenId);
        if (hasGlobalScope[tokenId] == globalScope) return;

        hasGlobalScope[tokenId] = globalScope;
        if (globalScope) {
            _globalAccessBalance[holder] += 1;
        } else {
            _globalAccessBalance[holder] -= 1;
        }

        emit MasterTokenGlobalScopeSet(tokenId, globalScope);
    }

    function addTokenScope(uint256 tokenId, address structure) external onlyOwnerOrGovernor {
        address holder = _requireOwned(tokenId);
        if (!_addScopeWithoutBalanceUpdate(tokenId, structure)) return;
        _structureAccessBalance[holder][structure] += 1;
        emit MasterTokenScopeAdded(tokenId, structure);
    }

    function removeTokenScope(uint256 tokenId, address structure) external onlyOwnerOrGovernor {
        address holder = _requireOwned(tokenId);
        if (!tokenHasScope[tokenId][structure]) revert StructureNotScoped(tokenId, structure);

        tokenHasScope[tokenId][structure] = false;
        _structureAccessBalance[holder][structure] -= 1;

        emit MasterTokenScopeRemoved(tokenId, structure);
    }

    function burn(uint256 tokenId) external onlyOwnerOrGovernor {
        _burn(tokenId);
        delete hasGlobalScope[tokenId];
        delete _tokenURIs[tokenId];
    }

    function supportedStructureAt(uint256 index) external view returns (address) {
        return _structureList[index];
    }

    function supportedStructureCount() external view returns (uint256) {
        return _structureList.length;
    }

    function supportedStructure(address structure) external view returns (SupportedStructure memory) {
        return _supportedStructures[structure];
    }

    function isSupportedStructure(address structure) public view returns (bool) {
        return _supportedStructures[structure].exists && _supportedStructures[structure].active;
    }

    function canGovern(address account, address structure) public view returns (bool) {
        if (!isSupportedStructure(structure)) return false;
        return _globalAccessBalance[account] > 0 || _structureAccessBalance[account][structure] > 0;
    }

    function tokenCanGovern(uint256 tokenId, address structure) public view returns (bool) {
        _requireOwned(tokenId);
        if (!isSupportedStructure(structure)) return false;
        return hasGlobalScope[tokenId] || tokenHasScope[tokenId][structure];
    }

    function tokenScopes(uint256 tokenId) external view returns (address[] memory) {
        _requireOwned(tokenId);
        address[] storage storedScopes = _tokenScopes[tokenId];
        uint256 activeCount;

        for (uint256 i = 0; i < storedScopes.length; ++i) {
            if (tokenHasScope[tokenId][storedScopes[i]]) {
                activeCount += 1;
            }
        }

        address[] memory activeScopes = new address[](activeCount);
        uint256 cursor;
        for (uint256 i = 0; i < storedScopes.length; ++i) {
            address structure = storedScopes[i];
            if (tokenHasScope[tokenId][structure]) {
                activeScopes[cursor++] = structure;
            }
        }

        return activeScopes;
    }

    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        return _tokenURIs[tokenId];
    }

    function _requireSupported(address structure) internal view {
        if (!_supportedStructures[structure].exists) revert UnsupportedStructure(structure);
    }

    function _addScopeWithoutBalanceUpdate(uint256 tokenId, address structure) internal returns (bool added) {
        _requireSupported(structure);
        if (tokenHasScope[tokenId][structure]) return false;

        tokenHasScope[tokenId][structure] = true;
        _tokenScopes[tokenId].push(structure);
        return true;
    }

    function _update(address to, uint256 tokenId, address auth)
        internal
        override(ERC721, ERC721Votes)
        returns (address previousOwner)
    {
        previousOwner = super._update(to, tokenId, auth);

        if (previousOwner != address(0) && hasGlobalScope[tokenId]) {
            _globalAccessBalance[previousOwner] -= 1;
        }
        if (to != address(0) && hasGlobalScope[tokenId]) {
            _globalAccessBalance[to] += 1;
        }

        address[] storage scopes = _tokenScopes[tokenId];
        for (uint256 i = 0; i < scopes.length; ++i) {
            address structure = scopes[i];
            if (!tokenHasScope[tokenId][structure]) continue;

            if (previousOwner != address(0)) {
                _structureAccessBalance[previousOwner][structure] -= 1;
            }
            if (to != address(0)) {
                _structureAccessBalance[to][structure] += 1;
            }
        }
    }

    function _increaseBalance(address account, uint128 value) internal override(ERC721, ERC721Votes) {
        super._increaseBalance(account, value);
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/MasterGovernor.sol
// -----------------------------------------------------------------------------

contract MasterGovernor is
    Governor,
    GovernorSettings,
    GovernorCountingSimple,
    GovernorVotes,
    GovernorVotesQuorumFraction
{
    constructor(
        IVotes token,
        uint48 initialVotingDelay,
        uint32 initialVotingPeriod,
        uint256 initialProposalThreshold,
        uint256 quorumNumeratorValue
    )
        Governor("Master Governor")
        GovernorSettings(initialVotingDelay, initialVotingPeriod, initialProposalThreshold)
        GovernorVotes(token)
        GovernorVotesQuorumFraction(quorumNumeratorValue)
    {}

    function votingDelay() public view override(Governor, GovernorSettings) returns (uint256) {
        return super.votingDelay();
    }

    function votingPeriod() public view override(Governor, GovernorSettings) returns (uint256) {
        return super.votingPeriod();
    }

    function proposalThreshold() public view override(Governor, GovernorSettings) returns (uint256) {
        return super.proposalThreshold();
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/HierarchyVoting.sol
// -----------------------------------------------------------------------------

contract HierarchyVoting is ReentrancyGuard {
    enum ProposalState {
        Pending,
        Active,
        Defeated,
        Succeeded,
        Executed,
        Canceled
    }

    struct Proposal {
        address proposer;
        address structure;
        IHierarchyVotingRules rules;
        bytes32 contextId;
        bytes32 actionId;
        uint64 voteStart;
        uint64 voteEnd;
        uint64 snapshotBlock;
        uint256 quorumVotes;
        uint256 approvalThresholdBps;
        uint256 forVotes;
        uint256 againstVotes;
        uint256 abstainVotes;
        uint256 totalValue;
        bool executed;
        bool canceled;
        string description;
    }

    struct ProposalCall {
        address target;
        uint256 value;
        bytes data;
    }

    struct ProposeInput {
        address structure;
        IHierarchyVotingRules rules;
        bytes32 contextId;
        bytes32 actionId;
        address[] targets;
        uint256[] values;
        bytes[] calldatas;
        string description;
    }

    uint256 public constant AGAINST = 0;
    uint256 public constant FOR = 1;
    uint256 public constant ABSTAIN = 2;
    uint256 public constant BPS_DENOMINATOR = 10_000;

    uint256 private _nextProposalId = 1;

    mapping(uint256 proposalId => Proposal) public proposals;
    mapping(uint256 proposalId => ProposalCall[]) private _proposalCalls;
    mapping(uint256 proposalId => mapping(address voter => bool)) public hasVoted;

    event ProposalCreated(
        uint256 indexed proposalId,
        address indexed proposer,
        address indexed structure,
        address rules,
        bytes32 contextId,
        bytes32 actionId,
        uint64 voteStart,
        uint64 voteEnd,
        uint64 snapshotBlock,
        string description
    );
    event VoteCast(uint256 indexed proposalId, address indexed voter, uint8 support, uint256 weight, string reason);
    event ProposalExecuted(uint256 indexed proposalId);
    event ProposalCanceled(uint256 indexed proposalId);

    error InvalidProposal();
    error InvalidVote();
    error ProposalNotActive();
    error ProposalNotExecutable();
    error AlreadyVoted();
    error NoVotingPower();
    error CallFailed(uint256 index, bytes returndata);
    error NotProposer();
    error InvalidExecutionValue(uint256 expected, uint256 actual);

    receive() external payable {}

    function propose(ProposeInput calldata input) external returns (uint256 proposalId) {
        if (
            input.targets.length == 0 || input.targets.length != input.values.length
                || input.targets.length != input.calldatas.length
        ) {
            revert InvalidProposal();
        }
        if (
            !input.rules.validateProposal(
                IHierarchyVotingRules.ProposalValidation({
                    proposer: msg.sender,
                    structure: input.structure,
                    contextId: input.contextId,
                    actionId: input.actionId,
                    targets: input.targets,
                    values: input.values,
                    calldatas: input.calldatas
                })
            )
        ) {
            revert InvalidProposal();
        }

        uint64 period = input.rules.votingPeriod(input.structure, input.contextId, input.actionId);
        uint256 thresholdBps = input.rules.approvalThresholdBps(input.structure, input.contextId, input.actionId);
        if (period == 0 || thresholdBps > BPS_DENOMINATOR) revert InvalidProposal();

        proposalId = _nextProposalId++;
        Proposal storage proposal = proposals[proposalId];
        proposal.proposer = msg.sender;
        proposal.structure = input.structure;
        proposal.rules = input.rules;
        proposal.contextId = input.contextId;
        proposal.actionId = input.actionId;
        proposal.voteStart = uint64(block.timestamp);
        proposal.voteEnd = uint64(block.timestamp) + period;
        proposal.snapshotBlock = block.number == 0 ? 0 : uint64(block.number - 1);
        proposal.quorumVotes = input.rules.quorumVotes(input.structure, input.contextId, input.actionId);
        proposal.approvalThresholdBps = thresholdBps;
        proposal.description = input.description;

        for (uint256 i = 0; i < input.targets.length; ++i) {
            _proposalCalls[proposalId].push(
                ProposalCall({target: input.targets[i], value: input.values[i], data: input.calldatas[i]})
            );
            proposal.totalValue += input.values[i];
        }

        emit ProposalCreated(
            proposalId,
            msg.sender,
            input.structure,
            address(input.rules),
            input.contextId,
            input.actionId,
            proposal.voteStart,
            proposal.voteEnd,
            proposal.snapshotBlock,
            input.description
        );
    }

    function castVote(uint256 proposalId, uint8 support, string calldata reason) external returns (uint256 weight) {
        Proposal storage proposal = proposals[proposalId];
        if (state(proposalId) != ProposalState.Active) revert ProposalNotActive();
        if (support > ABSTAIN) revert InvalidVote();
        if (hasVoted[proposalId][msg.sender]) revert AlreadyVoted();
        if (
            !proposal.rules.canVote(
                msg.sender,
                proposal.structure,
                proposal.contextId,
                proposal.actionId,
                proposal.snapshotBlock
            )
        ) {
            revert InvalidVote();
        }

        weight = proposal.rules.votingPower(
            msg.sender,
            proposal.structure,
            proposal.contextId,
            proposal.actionId,
            proposal.snapshotBlock
        );
        if (weight == 0) revert NoVotingPower();

        hasVoted[proposalId][msg.sender] = true;
        if (support == AGAINST) {
            proposal.againstVotes += weight;
        } else if (support == FOR) {
            proposal.forVotes += weight;
        } else {
            proposal.abstainVotes += weight;
        }

        emit VoteCast(proposalId, msg.sender, support, weight, reason);
    }

    function execute(uint256 proposalId) external payable nonReentrant {
        if (state(proposalId) != ProposalState.Succeeded) revert ProposalNotExecutable();
        Proposal storage proposal = proposals[proposalId];
        if (msg.value != proposal.totalValue) revert InvalidExecutionValue(proposal.totalValue, msg.value);
        if (!_proposalStillValid(proposalId)) revert ProposalNotExecutable();

        proposal.executed = true;
        ProposalCall[] storage calls = _proposalCalls[proposalId];
        for (uint256 i = 0; i < calls.length; ++i) {
            ProposalCall storage proposalCall = calls[i];
            (bool success, bytes memory returndata) = proposalCall.target.call{value: proposalCall.value}(proposalCall.data);
            if (!success) revert CallFailed(i, returndata);
        }

        emit ProposalExecuted(proposalId);
    }

    function cancel(uint256 proposalId) external {
        Proposal storage proposal = proposals[proposalId];
        if (msg.sender != proposal.proposer) revert NotProposer();
        if (proposal.executed || proposal.canceled) revert InvalidProposal();

        proposal.canceled = true;
        emit ProposalCanceled(proposalId);
    }

    function proposalCalls(uint256 proposalId) external view returns (ProposalCall[] memory) {
        return _proposalCalls[proposalId];
    }

    function state(uint256 proposalId) public view returns (ProposalState) {
        Proposal storage proposal = proposals[proposalId];
        if (proposal.proposer == address(0)) revert InvalidProposal();
        if (proposal.executed) return ProposalState.Executed;
        if (proposal.canceled) return ProposalState.Canceled;
        if (block.timestamp < proposal.voteStart) return ProposalState.Pending;
        if (block.timestamp <= proposal.voteEnd) return ProposalState.Active;
        if (!_quorumReached(proposal) || !_voteSucceeded(proposal)) return ProposalState.Defeated;
        return ProposalState.Succeeded;
    }

    function _quorumReached(Proposal storage proposal) internal view returns (bool) {
        return proposal.forVotes + proposal.againstVotes + proposal.abstainVotes >= proposal.quorumVotes;
    }

    function _voteSucceeded(Proposal storage proposal) internal view returns (bool) {
        uint256 decisiveVotes = proposal.forVotes + proposal.againstVotes;
        if (decisiveVotes == 0) return false;
        return proposal.forVotes * BPS_DENOMINATOR >= decisiveVotes * proposal.approvalThresholdBps;
    }

    function _proposalStillValid(uint256 proposalId) internal view returns (bool) {
        Proposal storage proposal = proposals[proposalId];
        ProposalCall[] storage calls = _proposalCalls[proposalId];

        address[] memory targets = new address[](calls.length);
        uint256[] memory values = new uint256[](calls.length);
        bytes[] memory calldatas = new bytes[](calls.length);

        for (uint256 i = 0; i < calls.length; ++i) {
            ProposalCall storage proposalCall = calls[i];
            targets[i] = proposalCall.target;
            values[i] = proposalCall.value;
            calldatas[i] = proposalCall.data;
        }

        return proposal.rules.validateProposal(
            IHierarchyVotingRules.ProposalValidation({
                proposer: proposal.proposer,
                structure: proposal.structure,
                contextId: proposal.contextId,
                actionId: proposal.actionId,
                targets: targets,
                values: values,
                calldatas: calldatas
            })
        );
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/rules/TokenStructureVotingRules.sol
// -----------------------------------------------------------------------------

contract TokenStructureVotingRules is Ownable, IHierarchyVotingRules {
    struct RuleConfig {
        bool exists;
        bool restrictTargets;
        bool restrictSelectors;
        uint64 votingPeriod;
        uint256 quorumBps;
        uint256 approvalThresholdBps;
        uint256 minimumProposerWeight;
    }

    uint256 public constant BPS_DENOMINATOR = 10_000;

    IHierarchyTokenStructure public immutable structureToken;
    mapping(bytes32 actionId => RuleConfig) public ruleConfigs;
    mapping(bytes32 actionId => mapping(address target => bool)) public allowedTargets;
    mapping(bytes32 actionId => mapping(address target => mapping(bytes4 selector => bool))) public allowedTargetSelectors;

    event RuleConfigured(bytes32 indexed actionId, RuleConfig config);
    event ActionTargetSet(bytes32 indexed actionId, address indexed target, bool allowed);
    event ActionTargetSelectorSet(bytes32 indexed actionId, address indexed target, bytes4 indexed selector, bool allowed);

    error InvalidConfiguration();

    constructor(IHierarchyTokenStructure structureToken_, address initialOwner) Ownable(initialOwner) {
        if (address(structureToken_) == address(0)) revert InvalidConfiguration();
        structureToken = structureToken_;
    }

    function configureRule(bytes32 actionId, RuleConfig calldata config) external onlyOwner {
        if (
            config.votingPeriod == 0 || config.quorumBps > BPS_DENOMINATOR
                || config.approvalThresholdBps > BPS_DENOMINATOR
        ) {
            revert InvalidConfiguration();
        }

        ruleConfigs[actionId] = config;
        emit RuleConfigured(actionId, config);
    }

    function setActionTarget(bytes32 actionId, address target, bool allowed) external onlyOwner {
        allowedTargets[actionId][target] = allowed;
        emit ActionTargetSet(actionId, target, allowed);
    }

    function setActionTargetSelector(
        bytes32 actionId,
        address target,
        bytes4 selector,
        bool allowed
    ) external onlyOwner {
        allowedTargetSelectors[actionId][target][selector] = allowed;
        emit ActionTargetSelectorSet(actionId, target, selector, allowed);
    }

    function votingPeriod(address structure, bytes32, bytes32 actionId) external view returns (uint64) {
        if (structure != address(structureToken)) return 0;
        return ruleConfigs[actionId].votingPeriod;
    }

    function approvalThresholdBps(address structure, bytes32, bytes32 actionId) external view returns (uint256) {
        if (structure != address(structureToken)) return BPS_DENOMINATOR + 1;
        RuleConfig memory config = ruleConfigs[actionId];
        return config.exists ? config.approvalThresholdBps : BPS_DENOMINATOR + 1;
    }

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256) {
        if (structure != address(structureToken)) return type(uint256).max;
        RuleConfig memory config = ruleConfigs[actionId];
        if (!config.exists) return type(uint256).max;

        uint256 totalWeight = structureToken.totalVotingWeight(contextId);
        if (totalWeight == 0) return 1;

        uint256 quorum = (totalWeight * config.quorumBps + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        return quorum == 0 ? 1 : quorum;
    }

    function validateProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        external
        view
        returns (bool)
    {
        if (proposal.structure != address(structureToken) || proposal.targets.length == 0) return false;

        RuleConfig memory config = ruleConfigs[proposal.actionId];
        if (!config.exists) return false;
        if (structureToken.memberVotingWeight(proposal.proposer, proposal.contextId) < config.minimumProposerWeight) {
            return false;
        }

        if (config.restrictTargets) {
            for (uint256 i = 0; i < proposal.targets.length; ++i) {
                if (!allowedTargets[proposal.actionId][proposal.targets[i]]) return false;
            }
        }
        if (config.restrictSelectors) {
            if (proposal.targets.length != proposal.calldatas.length) return false;
            for (uint256 i = 0; i < proposal.targets.length; ++i) {
                if (proposal.calldatas[i].length < 4) return false;
                if (
                    !allowedTargetSelectors[proposal.actionId][proposal.targets[i]][_selector(proposal.calldatas[i])]
                ) {
                    return false;
                }
            }
        }

        return true;
    }

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64
    ) external view returns (bool) {
        return structure == address(structureToken) && ruleConfigs[actionId].exists
            && structureToken.hasMember(voter, contextId);
    }

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64
    ) external view returns (uint256) {
        if (structure != address(structureToken) || !ruleConfigs[actionId].exists) return 0;
        return structureToken.memberVotingWeight(voter, contextId);
    }

    function _selector(bytes calldata callData) internal pure returns (bytes4 selector) {
        assembly {
            selector := calldataload(callData.offset)
        }
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/army/UkrainianArmyRanks.sol
// -----------------------------------------------------------------------------

contract UkrainianArmyRanks is ERC721, Ownable, IHierarchyTokenStructure {
    enum Rank {
        Unset,
        Soldier,
        Sergeant,
        Lieutenant,
        Captain,
        Major,
        Colonel,
        General,
        CommanderInChief
    }

    uint256 private _nextTokenId = 1;
    uint8 private constant _MAX_RANK = 8;

    IMasterAccessNFT public immutable masterAccess;
    mapping(address executor => bool) public isGovernanceExecutor;
    mapping(uint256 tokenId => Rank) public rankOf;
    mapping(uint256 tokenId => string) private _tokenURIs;
    mapping(address account => mapping(uint8 rank => uint256)) private _rankBalance;
    mapping(address account => mapping(uint8 rank => uint64)) private _rankActiveFromBlock;
    mapping(address account => uint256) private _activeRankBalance;
    mapping(address account => uint64) private _rankHolderFromBlock;
    mapping(address account => uint256) public directOfficerTokenOf;
    mapping(address account => uint64) public directOfficerAssignedFromBlock;
    mapping(uint256 officerTokenId => uint256) public directSubordinateCountOf;

    uint256 public totalRankHolders;
    uint256 public totalRankWeight;

    event RankAssigned(uint256 indexed tokenId, address indexed account, Rank rank, address indexed assignedBy);
    event RankRevoked(uint256 indexed tokenId, address indexed account, Rank rank, address indexed revokedBy);
    event GovernanceExecutorSet(address indexed executor, bool allowed);
    event DirectOfficerSet(address indexed account, uint256 indexed officerTokenId);

    error MasterAccessRequired();
    error RankRequired(Rank requiredRank);
    error ArmyRankHolderRequired();
    error InvalidRank();
    error RankIsNonTransferable();
    error NotSuperior();
    error NotAuthorized();
    error ZeroAddress();

    constructor(IMasterAccessNFT masterAccess_, address initialOwner)
        ERC721("Ukrainian Army Governance Rank", "UAGR")
        Ownable(initialOwner)
    {
        if (address(masterAccess_) == address(0)) revert ZeroAddress();
        masterAccess = masterAccess_;
    }

    function assignRank(
        address account,
        Rank rank,
        string calldata tokenURI_
    ) external returns (uint256 tokenId) {
        return _assignRank(account, rank, tokenURI_, 0);
    }

    function assignRank(
        address account,
        Rank rank,
        string calldata tokenURI_,
        uint256 directOfficerTokenId
    ) external returns (uint256 tokenId) {
        return _assignRank(account, rank, tokenURI_, directOfficerTokenId);
    }

    function setGovernanceExecutor(address executor, bool allowed) external onlyOwner {
        isGovernanceExecutor[executor] = allowed;
        emit GovernanceExecutorSet(executor, allowed);
    }

    function setDirectOfficer(address account, uint256 officerTokenId) external {
        if (account == address(0)) revert ZeroAddress();
        if (!_canGovernStructure() && (officerTokenId == 0 || ownerOf(officerTokenId) != msg.sender)) {
            revert NotAuthorized();
        }
        _setDirectOfficer(account, officerTokenId);
    }

    function revokeRank(uint256 tokenId) external {
        address account = ownerOf(tokenId);
        Rank rank = rankOf[tokenId];

        if (!isGovernanceExecutor[msg.sender]) {
            if (_isTopRank(rank)) {
                _requireMasterAccess();
            } else if (!masterAccess.canGovern(msg.sender, address(this))) {
                if (uint8(highestRankOf(msg.sender)) <= uint8(rank)) revert NotSuperior();
            }
        }

        _burn(tokenId);
        delete rankOf[tokenId];
        delete _tokenURIs[tokenId];

        emit RankRevoked(tokenId, account, rank, msg.sender);
    }

    function highestRankOf(address account) public view returns (Rank) {
        for (uint8 rank = _MAX_RANK; rank > 0; --rank) {
            if (_rankBalance[account][rank] > 0) {
                return Rank(rank);
            }
        }
        return Rank.Unset;
    }

    function highestRankOfAt(address account, uint64 snapshotBlock) public view returns (Rank) {
        for (uint8 rank = _MAX_RANK; rank > 0; --rank) {
            uint64 activeFromBlock = _rankActiveFromBlock[account][rank];
            if (_rankBalance[account][rank] > 0 && activeFromBlock != 0 && activeFromBlock <= snapshotBlock) {
                return Rank(rank);
            }
        }
        return Rank.Unset;
    }

    function hasRankAtLeast(address account, Rank minimumRank) external view returns (bool) {
        return uint8(highestRankOf(account)) >= uint8(minimumRank);
    }

    function rankBalanceOf(address account, Rank rank) external view returns (uint256) {
        return _rankBalance[account][uint8(rank)];
    }

    function isDirectSubordinate(address account, uint256 officerTokenId) external view returns (bool) {
        return _isDirectSubordinate(account, officerTokenId);
    }

    function wasDirectSubordinateAt(
        address account,
        uint256 officerTokenId,
        uint64 snapshotBlock
    ) external view returns (bool) {
        return _isDirectSubordinate(account, officerTokenId) && directOfficerAssignedFromBlock[account] != 0
            && directOfficerAssignedFromBlock[account] <= snapshotBlock;
    }

    function hasMember(address account, bytes32 contextId) external view returns (bool) {
        if (contextId == bytes32(0)) return _activeRankBalance[account] > 0;
        return _isDirectSubordinate(account, uint256(contextId));
    }

    function memberVotingWeight(address account, bytes32 contextId) external view returns (uint256) {
        if (contextId == bytes32(0)) return uint8(highestRankOf(account));
        return _isDirectSubordinate(account, uint256(contextId)) ? 1 : 0;
    }

    function memberCount(bytes32 contextId) external view returns (uint256) {
        if (contextId == bytes32(0)) return totalRankHolders;
        uint256 officerTokenId = uint256(contextId);
        if (_ownerOf(officerTokenId) == address(0)) return 0;
        return directSubordinateCountOf[officerTokenId];
    }

    function totalVotingWeight(bytes32 contextId) external view returns (uint256) {
        if (contextId == bytes32(0)) return totalRankWeight;
        uint256 officerTokenId = uint256(contextId);
        if (_ownerOf(officerTokenId) == address(0)) return 0;
        return directSubordinateCountOf[officerTokenId];
    }

    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        return _tokenURIs[tokenId];
    }

    function _assignRank(
        address account,
        Rank rank,
        string calldata tokenURI_,
        uint256 directOfficerTokenId
    ) internal returns (uint256 tokenId) {
        if (account == address(0)) revert ZeroAddress();
        _requireCanAssign(rank);

        tokenId = _nextTokenId++;
        rankOf[tokenId] = rank;
        _tokenURIs[tokenId] = tokenURI_;
        _safeMint(account, tokenId);
        if (directOfficerTokenId != 0) {
            _setDirectOfficer(account, directOfficerTokenId);
        }

        emit RankAssigned(tokenId, account, rank, msg.sender);
    }

    function _requireCanAssign(Rank rank) internal view {
        if (rank == Rank.Unset) revert InvalidRank();
        if (isGovernanceExecutor[msg.sender]) return;

        if (_isTopRank(rank)) {
            _requireMasterAccess();
            return;
        }

        if (masterAccess.canGovern(msg.sender, address(this))) return;
        if (uint8(highestRankOf(msg.sender)) <= uint8(rank)) revert NotSuperior();
    }

    function _requireMasterAccess() internal view {
        if (!_canGovernStructure()) revert MasterAccessRequired();
    }

    function _canGovernStructure() internal view returns (bool) {
        return isGovernanceExecutor[msg.sender] || masterAccess.canGovern(msg.sender, address(this));
    }

    function _isTopRank(Rank rank) internal pure returns (bool) {
        return rank == Rank.General || rank == Rank.CommanderInChief;
    }

    function _isDirectSubordinate(address account, uint256 officerTokenId) internal view returns (bool) {
        return officerTokenId != 0 && _ownerOf(officerTokenId) != address(0)
            && directOfficerTokenOf[account] == officerTokenId;
    }

    function _setDirectOfficer(address account, uint256 officerTokenId) internal {
        if (_activeRankBalance[account] == 0) revert ArmyRankHolderRequired();
        uint256 previousOfficerTokenId = directOfficerTokenOf[account];
        if (previousOfficerTokenId == officerTokenId) return;

        if (officerTokenId != 0) {
            address officer = ownerOf(officerTokenId);
            if (uint8(rankOf[officerTokenId]) <= uint8(highestRankOf(account))) revert NotSuperior();
            if (officer == account) revert NotSuperior();
            directSubordinateCountOf[officerTokenId] += 1;
        }
        if (previousOfficerTokenId != 0) {
            _decreaseDirectSubordinateCount(previousOfficerTokenId);
        }

        directOfficerTokenOf[account] = officerTokenId;
        directOfficerAssignedFromBlock[account] = officerTokenId == 0 ? 0 : uint64(block.number);
        emit DirectOfficerSet(account, officerTokenId);
    }

    function _clearDirectOfficer(address account) internal {
        uint256 previousOfficerTokenId = directOfficerTokenOf[account];
        if (previousOfficerTokenId == 0) return;

        _decreaseDirectSubordinateCount(previousOfficerTokenId);
        directOfficerTokenOf[account] = 0;
        directOfficerAssignedFromBlock[account] = 0;
        emit DirectOfficerSet(account, 0);
    }

    function _decreaseDirectSubordinateCount(uint256 officerTokenId) internal {
        if (directSubordinateCountOf[officerTokenId] > 0) {
            directSubordinateCountOf[officerTokenId] -= 1;
        }
    }

    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address previousOwner)
    {
        previousOwner = _ownerOf(tokenId);
        if (previousOwner != address(0) && to != address(0)) revert RankIsNonTransferable();

        previousOwner = super._update(to, tokenId, auth);
        Rank rank = rankOf[tokenId];

        if (previousOwner != address(0)) {
            if (_activeRankBalance[previousOwner] == 1) {
                _clearDirectOfficer(previousOwner);
            }
            uint8 rankIndex = uint8(rank);
            _rankBalance[previousOwner][rankIndex] -= 1;
            if (_rankBalance[previousOwner][rankIndex] == 0) {
                _rankActiveFromBlock[previousOwner][rankIndex] = 0;
            }
            _activeRankBalance[previousOwner] -= 1;
            totalRankWeight -= uint8(rank);
            if (_activeRankBalance[previousOwner] == 0) {
                _rankHolderFromBlock[previousOwner] = 0;
                totalRankHolders -= 1;
            }
        }
        if (to != address(0)) {
            if (_activeRankBalance[to] == 0) {
                _rankHolderFromBlock[to] = uint64(block.number);
                totalRankHolders += 1;
            }
            uint8 mintedRankIndex = uint8(rank);
            if (_rankBalance[to][mintedRankIndex] == 0) {
                _rankActiveFromBlock[to][mintedRankIndex] = uint64(block.number);
            }
            _rankBalance[to][mintedRankIndex] += 1;
            _activeRankBalance[to] += 1;
            totalRankWeight += uint8(rank);
        }
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/army/ArmyHierarchyVotingRules.sol
// -----------------------------------------------------------------------------

contract ArmyHierarchyVotingRules is Ownable, IHierarchyVotingRules {
    bytes32 public constant ACTION_FIRE_DIRECT_OFFICER = keccak256("ARMY_FIRE_DIRECT_OFFICER");
    bytes32 public constant ACTION_ADD_MASTER_HOLDER = keccak256("ARMY_ADD_MASTER_HOLDER");
    bytes32 public constant ACTION_REMOVE_MASTER_HOLDER = keccak256("ARMY_REMOVE_MASTER_HOLDER");

    uint256 public constant BPS_DENOMINATOR = 10_000;

    UkrainianArmyRanks public immutable army;
    MasterAccessNFT public immutable masterAccess;

    uint64 public fireOfficerVotingPeriod;
    uint64 public masterAccessVotingPeriod;
    uint256 public fireOfficerQuorumBps;
    uint256 public masterAccessQuorumBps;
    uint256 public fireOfficerApprovalBps;
    uint256 public masterAccessApprovalBps;

    event RuleConfigUpdated(
        uint64 fireOfficerVotingPeriod,
        uint64 masterAccessVotingPeriod,
        uint256 fireOfficerQuorumBps,
        uint256 masterAccessQuorumBps,
        uint256 fireOfficerApprovalBps,
        uint256 masterAccessApprovalBps
    );

    error InvalidConfiguration();

    constructor(
        UkrainianArmyRanks army_,
        MasterAccessNFT masterAccess_,
        address initialOwner
    ) Ownable(initialOwner) {
        if (address(army_) == address(0) || address(masterAccess_) == address(0)) revert InvalidConfiguration();
        army = army_;
        masterAccess = masterAccess_;

        fireOfficerVotingPeriod = 3 days;
        masterAccessVotingPeriod = 7 days;
        fireOfficerQuorumBps = 5_000;
        masterAccessQuorumBps = 4_000;
        fireOfficerApprovalBps = 6_667;
        masterAccessApprovalBps = 6_000;
    }

    function setRuleConfig(
        uint64 fireOfficerVotingPeriod_,
        uint64 masterAccessVotingPeriod_,
        uint256 fireOfficerQuorumBps_,
        uint256 masterAccessQuorumBps_,
        uint256 fireOfficerApprovalBps_,
        uint256 masterAccessApprovalBps_
    ) external onlyOwner {
        if (
            fireOfficerVotingPeriod_ == 0 || masterAccessVotingPeriod_ == 0
                || fireOfficerQuorumBps_ > BPS_DENOMINATOR || masterAccessQuorumBps_ > BPS_DENOMINATOR
                || fireOfficerApprovalBps_ > BPS_DENOMINATOR || masterAccessApprovalBps_ > BPS_DENOMINATOR
        ) {
            revert InvalidConfiguration();
        }

        fireOfficerVotingPeriod = fireOfficerVotingPeriod_;
        masterAccessVotingPeriod = masterAccessVotingPeriod_;
        fireOfficerQuorumBps = fireOfficerQuorumBps_;
        masterAccessQuorumBps = masterAccessQuorumBps_;
        fireOfficerApprovalBps = fireOfficerApprovalBps_;
        masterAccessApprovalBps = masterAccessApprovalBps_;

        emit RuleConfigUpdated(
            fireOfficerVotingPeriod_,
            masterAccessVotingPeriod_,
            fireOfficerQuorumBps_,
            masterAccessQuorumBps_,
            fireOfficerApprovalBps_,
            masterAccessApprovalBps_
        );
    }

    function officerContext(uint256 officerTokenId) external pure returns (bytes32) {
        return bytes32(officerTokenId);
    }

    function votingPeriod(address structure, bytes32, bytes32 actionId) external view returns (uint64) {
        if (structure != address(army)) return 0;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) return fireOfficerVotingPeriod;
        if (_isMasterAccessAction(actionId)) return masterAccessVotingPeriod;
        return 0;
    }

    function approvalThresholdBps(address structure, bytes32, bytes32 actionId) external view returns (uint256) {
        if (structure != address(army)) return BPS_DENOMINATOR + 1;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) return fireOfficerApprovalBps;
        if (_isMasterAccessAction(actionId)) return masterAccessApprovalBps;
        return BPS_DENOMINATOR + 1;
    }

    function quorumVotes(address structure, bytes32 contextId, bytes32 actionId) external view returns (uint256) {
        if (structure != address(army)) return type(uint256).max;

        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return _quorumFrom(army.memberCount(contextId), fireOfficerQuorumBps);
        }

        if (_isMasterAccessAction(actionId)) {
            return _quorumFrom(army.totalVotingWeight(bytes32(0)), masterAccessQuorumBps);
        }

        return type(uint256).max;
    }

    function validateProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        external
        view
        returns (bool)
    {
        if (
            proposal.structure != address(army) || proposal.targets.length != 1 || proposal.values.length != 1
                || proposal.calldatas.length != 1 || proposal.values[0] != 0 || proposal.calldatas[0].length < 4
        ) {
            return false;
        }

        if (proposal.actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return _validFireDirectOfficerProposal(proposal);
        }

        if (proposal.actionId == ACTION_ADD_MASTER_HOLDER) {
            return _validAddMasterHolderProposal(proposal);
        }

        if (proposal.actionId == ACTION_REMOVE_MASTER_HOLDER) {
            return _validRemoveMasterHolderProposal(proposal);
        }

        return false;
    }

    function canVote(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (bool) {
        if (structure != address(army)) return false;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return army.wasDirectSubordinateAt(voter, uint256(contextId), snapshotBlock);
        }
        if (_isMasterAccessAction(actionId)) {
            return army.highestRankOfAt(voter, snapshotBlock) != UkrainianArmyRanks.Rank.Unset;
        }
        return false;
    }

    function votingPower(
        address voter,
        address structure,
        bytes32 contextId,
        bytes32 actionId,
        uint64 snapshotBlock
    ) external view returns (uint256) {
        if (structure != address(army)) return 0;
        if (actionId == ACTION_FIRE_DIRECT_OFFICER) {
            return army.wasDirectSubordinateAt(voter, uint256(contextId), snapshotBlock) ? 1 : 0;
        }
        if (_isMasterAccessAction(actionId)) {
            return uint8(army.highestRankOfAt(voter, snapshotBlock));
        }
        return 0;
    }

    function _isMasterAccessAction(bytes32 actionId) internal pure returns (bool) {
        return actionId == ACTION_ADD_MASTER_HOLDER || actionId == ACTION_REMOVE_MASTER_HOLDER;
    }

    function _validFireDirectOfficerProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        uint256 officerTokenId = uint256(proposal.contextId);
        return officerTokenId != 0 && army.isDirectSubordinate(proposal.proposer, officerTokenId)
            && proposal.targets[0] == address(army)
            && _selector(proposal.calldatas[0]) == UkrainianArmyRanks.revokeRank.selector
            && _uint256Argument(proposal.calldatas[0], 0) == officerTokenId;
    }

    function _validAddMasterHolderProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        return army.highestRankOf(proposal.proposer) != UkrainianArmyRanks.Rank.Unset
            && proposal.targets[0] == address(masterAccess)
            && _selector(proposal.calldatas[0]) == MasterAccessNFT.mint.selector
            && _uint256Argument(proposal.calldatas[0], 1) == 0
            && _addressArrayArgumentIsSingle(proposal.calldatas[0], 2, address(army));
    }

    function _validRemoveMasterHolderProposal(IHierarchyVotingRules.ProposalValidation calldata proposal)
        internal
        view
        returns (bool)
    {
        return army.highestRankOf(proposal.proposer) != UkrainianArmyRanks.Rank.Unset
            && proposal.targets[0] == address(masterAccess)
            && _selector(proposal.calldatas[0]) == MasterAccessNFT.burn.selector
            && _tokenIsArmyScopedMaster(_uint256Argument(proposal.calldatas[0], 0));
    }

    function _quorumFrom(uint256 totalWeight, uint256 quorumBps) internal pure returns (uint256) {
        if (totalWeight == 0) return 1;
        uint256 quorum = (totalWeight * quorumBps + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        return quorum == 0 ? 1 : quorum;
    }

    function _selector(bytes calldata callData) internal pure returns (bytes4 selector) {
        assembly {
            selector := calldataload(callData.offset)
        }
    }

    function _uint256Argument(bytes calldata callData, uint256 index) internal pure returns (uint256 value) {
        if (callData.length < 4 + (index + 1) * 32) return type(uint256).max;
        assembly {
            value := calldataload(add(add(callData.offset, 4), mul(index, 32)))
        }
    }

    function _addressArrayArgumentIsSingle(
        bytes calldata callData,
        uint256 index,
        address needle
    ) internal pure returns (bool) {
        uint256 offset = _uint256Argument(callData, index);
        if (offset == type(uint256).max) return false;

        uint256 lengthPosition = 4 + offset;
        if (callData.length < lengthPosition + 32) return false;

        uint256 length;
        assembly {
            length := calldataload(add(callData.offset, lengthPosition))
        }

        uint256 elementsPosition = lengthPosition + 32;
        if (length > (type(uint256).max - elementsPosition) / 32) return false;
        if (callData.length < elementsPosition + length * 32) return false;

        if (length != 1) return false;

        uint256 word;
        assembly {
            word := calldataload(add(callData.offset, elementsPosition))
        }

        return address(uint160(word)) == needle;
    }

    function _tokenIsArmyScopedMaster(uint256 tokenId) internal view returns (bool) {
        if (tokenId == type(uint256).max) return false;

        try masterAccess.ownerOf(tokenId) returns (address holder) {
            holder;
        } catch {
            return false;
        }

        if (masterAccess.hasGlobalScope(tokenId)) return false;

        try masterAccess.tokenScopes(tokenId) returns (address[] memory scopes) {
            return scopes.length == 1 && scopes[0] == address(army);
        } catch {
            return false;
        }
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/army/ArmyBureaucracy.sol
// -----------------------------------------------------------------------------

abstract contract ArmyAdministrativeAccess is Ownable {
    UkrainianArmyRanks public immutable army;

    error ArmyRankHolderRequired();
    error ArmyRankRequired(UkrainianArmyRanks.Rank minimumRank);
    error DirectOfficerRequired();
    error SuperiorRequired();
    error NotAuthorized();
    error InvalidState();
    error InvalidInput();
    error ZeroAddress();

    constructor(UkrainianArmyRanks army_, address initialOwner) Ownable(initialOwner) {
        if (address(army_) == address(0)) revert ZeroAddress();
        army = army_;
    }

    modifier onlyRankHolder() {
        if (!_isRankHolder(msg.sender)) revert ArmyRankHolderRequired();
        _;
    }

    modifier onlyRankAtLeast(UkrainianArmyRanks.Rank minimumRank) {
        _requireRankAtLeast(msg.sender, minimumRank);
        _;
    }

    function _isRankHolder(address account) internal view returns (bool) {
        return army.highestRankOf(account) != UkrainianArmyRanks.Rank.Unset;
    }

    function _requireRankAtLeast(address account, UkrainianArmyRanks.Rank minimumRank) internal view {
        if (uint8(army.highestRankOf(account)) < uint8(minimumRank)) revert ArmyRankRequired(minimumRank);
    }

    function _requireSuperiorTo(address account) internal view {
        if (uint8(army.highestRankOf(msg.sender)) <= uint8(army.highestRankOf(account))) revert SuperiorRequired();
    }

    function _isDirectOfficerOf(address officer, address subordinate) internal view returns (bool) {
        uint256 officerTokenId = army.directOfficerTokenOf(subordinate);
        if (officerTokenId == 0) return false;

        try army.ownerOf(officerTokenId) returns (address holder) {
            return holder == officer;
        } catch {
            return false;
        }
    }

    function _canAdminister(address account, UkrainianArmyRanks.Rank fallbackRank) internal view returns (bool) {
        return _isDirectOfficerOf(msg.sender, account)
            || uint8(army.highestRankOf(msg.sender)) >= uint8(fallbackRank)
            || msg.sender == owner();
    }
}

contract ArmyUnitRegistry is ArmyAdministrativeAccess {
    struct Unit {
        bytes32 parentUnitId;
        uint256 commanderTokenId;
        address clerk;
        string metadataURI;
        bool active;
        uint64 createdAt;
    }

    struct UnitAssignment {
        bytes32 unitId;
        bytes32 dutyRole;
        bool active;
        uint64 assignedAt;
        address assignedBy;
    }

    mapping(bytes32 unitId => Unit) public units;
    mapping(address account => UnitAssignment) public assignmentOf;
    mapping(bytes32 unitId => uint256) public unitMemberCount;

    event UnitCreated(bytes32 indexed unitId, bytes32 indexed parentUnitId, uint256 indexed commanderTokenId);
    event UnitUpdated(bytes32 indexed unitId, bytes32 indexed parentUnitId, uint256 indexed commanderTokenId);
    event UnitClerkSet(bytes32 indexed unitId, address indexed clerk);
    event UnitStatusSet(bytes32 indexed unitId, bool active);
    event UnitAssigned(address indexed account, bytes32 indexed unitId, bytes32 indexed dutyRole);
    event UnitRemoved(address indexed account, bytes32 indexed unitId);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function createUnit(
        bytes32 unitId,
        bytes32 parentUnitId,
        uint256 commanderTokenId,
        address clerk,
        string calldata metadataURI
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        if (unitId == bytes32(0) || units[unitId].createdAt != 0) revert InvalidInput();
        if (parentUnitId != bytes32(0) && !units[parentUnitId].active) revert InvalidState();
        _requireCommanderToken(commanderTokenId);
        if (clerk != address(0) && !_isRankHolder(clerk)) revert ArmyRankHolderRequired();

        units[unitId] = Unit({
            parentUnitId: parentUnitId,
            commanderTokenId: commanderTokenId,
            clerk: clerk,
            metadataURI: metadataURI,
            active: true,
            createdAt: uint64(block.timestamp)
        });

        emit UnitCreated(unitId, parentUnitId, commanderTokenId);
        if (clerk != address(0)) emit UnitClerkSet(unitId, clerk);
    }

    function updateUnit(
        bytes32 unitId,
        bytes32 parentUnitId,
        uint256 commanderTokenId,
        string calldata metadataURI
    ) external {
        _requireUnitCommand(unitId);
        if (parentUnitId != bytes32(0) && !units[parentUnitId].active) revert InvalidState();
        _requireCommanderToken(commanderTokenId);

        Unit storage unit = units[unitId];
        unit.parentUnitId = parentUnitId;
        unit.commanderTokenId = commanderTokenId;
        unit.metadataURI = metadataURI;

        emit UnitUpdated(unitId, parentUnitId, commanderTokenId);
    }

    function setUnitClerk(bytes32 unitId, address clerk) external {
        _requireUnitCommand(unitId);
        if (clerk != address(0) && !_isRankHolder(clerk)) revert ArmyRankHolderRequired();

        units[unitId].clerk = clerk;
        emit UnitClerkSet(unitId, clerk);
    }

    function setUnitStatus(bytes32 unitId, bool active) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        _requireExistingUnit(unitId);
        units[unitId].active = active;
        emit UnitStatusSet(unitId, active);
    }

    function assignToUnit(address account, bytes32 unitId, bytes32 dutyRole) external {
        if (account == address(0)) revert ZeroAddress();
        _requireActiveUnit(unitId);
        if (!_isRankHolder(account)) revert ArmyRankHolderRequired();
        if (!_canAdminUnit(unitId)) revert NotAuthorized();

        _clearAssignment(account);
        assignmentOf[account] = UnitAssignment({
            unitId: unitId,
            dutyRole: dutyRole,
            active: true,
            assignedAt: uint64(block.timestamp),
            assignedBy: msg.sender
        });
        unitMemberCount[unitId] += 1;

        emit UnitAssigned(account, unitId, dutyRole);
    }

    function removeFromUnit(address account) external {
        if (account == address(0)) revert ZeroAddress();
        bytes32 unitId = assignmentOf[account].unitId;
        if (unitId == bytes32(0)) revert InvalidState();
        if (!_canAdminUnit(unitId) && !_canAdminister(account, UkrainianArmyRanks.Rank.Captain)) revert NotAuthorized();

        _clearAssignment(account);
        emit UnitRemoved(account, unitId);
    }

    function commanderOf(bytes32 unitId) external view returns (address) {
        _requireExistingUnit(unitId);
        return army.ownerOf(units[unitId].commanderTokenId);
    }

    function canAdminUnit(address account, bytes32 unitId) external view returns (bool) {
        return _canAdminUnitFor(account, unitId);
    }

    function _clearAssignment(address account) internal {
        UnitAssignment storage assignment = assignmentOf[account];
        if (!assignment.active) return;

        unitMemberCount[assignment.unitId] -= 1;
        delete assignmentOf[account];
    }

    function _requireCommanderToken(uint256 commanderTokenId) internal view {
        if (commanderTokenId == 0) revert InvalidInput();
        army.ownerOf(commanderTokenId);
        if (uint8(army.rankOf(commanderTokenId)) < uint8(UkrainianArmyRanks.Rank.Lieutenant)) {
            revert ArmyRankRequired(UkrainianArmyRanks.Rank.Lieutenant);
        }
    }

    function _requireExistingUnit(bytes32 unitId) internal view {
        if (unitId == bytes32(0) || units[unitId].createdAt == 0) revert InvalidInput();
    }

    function _requireActiveUnit(bytes32 unitId) internal view {
        _requireExistingUnit(unitId);
        if (!units[unitId].active) revert InvalidState();
    }

    function _requireUnitCommand(bytes32 unitId) internal view {
        _requireExistingUnit(unitId);
        if (!_canCommandUnit(unitId)) revert NotAuthorized();
    }

    function _canAdminUnit(bytes32 unitId) internal view returns (bool) {
        return _canAdminUnitFor(msg.sender, unitId);
    }

    function _canCommandUnit(bytes32 unitId) internal view returns (bool) {
        return _canCommandUnitFor(msg.sender, unitId);
    }

    function _canAdminUnitFor(address account, bytes32 unitId) internal view returns (bool) {
        Unit storage unit = units[unitId];
        if (unit.createdAt == 0) return false;
        if (account == owner()) return true;
        if (account == unit.clerk) return true;
        if (uint8(army.highestRankOf(account)) >= uint8(UkrainianArmyRanks.Rank.Major)) return true;

        try army.ownerOf(unit.commanderTokenId) returns (address commander) {
            return commander == account;
        } catch {
            return false;
        }
    }

    function _canCommandUnitFor(address account, bytes32 unitId) internal view returns (bool) {
        Unit storage unit = units[unitId];
        if (unit.createdAt == 0) return false;
        if (account == owner()) return true;
        if (uint8(army.highestRankOf(account)) >= uint8(UkrainianArmyRanks.Rank.Major)) return true;

        try army.ownerOf(unit.commanderTokenId) returns (address commander) {
            return commander == account;
        } catch {
            return false;
        }
    }
}

contract ActingAppointments is ArmyAdministrativeAccess {
    struct Appointment {
        address principal;
        address delegate;
        bytes32 unitId;
        bytes32 authorityHash;
        uint64 validUntil;
        bool active;
        address grantedBy;
        uint64 grantedAt;
    }

    uint256 private _nextAppointmentId = 1;
    mapping(uint256 appointmentId => Appointment) public appointments;
    mapping(address principal => mapping(address delegate => uint256)) public activeAppointmentOf;

    event AppointmentGranted(
        uint256 indexed appointmentId,
        address indexed principal,
        address indexed delegate,
        bytes32 unitId,
        uint64 validUntil
    );
    event AppointmentRevoked(uint256 indexed appointmentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function grantAppointment(
        address principal,
        address delegate,
        bytes32 unitId,
        bytes32 authorityHash,
        uint64 validUntil
    ) external returns (uint256 appointmentId) {
        if (principal == address(0) || delegate == address(0)) revert ZeroAddress();
        if (!_isRankHolder(principal) || !_isRankHolder(delegate)) revert ArmyRankHolderRequired();
        if (validUntil <= block.timestamp) revert InvalidInput();
        if (msg.sender != principal && !_canAdminister(principal, UkrainianArmyRanks.Rank.Major)) revert NotAuthorized();
        if (uint8(army.highestRankOf(delegate)) > uint8(army.highestRankOf(principal))) revert SuperiorRequired();

        uint256 previousAppointmentId = activeAppointmentOf[principal][delegate];
        if (previousAppointmentId != 0) appointments[previousAppointmentId].active = false;

        appointmentId = _nextAppointmentId++;
        appointments[appointmentId] = Appointment({
            principal: principal,
            delegate: delegate,
            unitId: unitId,
            authorityHash: authorityHash,
            validUntil: validUntil,
            active: true,
            grantedBy: msg.sender,
            grantedAt: uint64(block.timestamp)
        });
        activeAppointmentOf[principal][delegate] = appointmentId;

        emit AppointmentGranted(appointmentId, principal, delegate, unitId, validUntil);
    }

    function revokeAppointment(uint256 appointmentId) external {
        Appointment storage appointment = appointments[appointmentId];
        if (!appointment.active) revert InvalidState();
        if (
            msg.sender != appointment.principal && msg.sender != appointment.delegate
                && msg.sender != appointment.grantedBy
                && !_canAdminister(appointment.principal, UkrainianArmyRanks.Rank.Major)
        ) {
            revert NotAuthorized();
        }

        appointment.active = false;
        if (activeAppointmentOf[appointment.principal][appointment.delegate] == appointmentId) {
            delete activeAppointmentOf[appointment.principal][appointment.delegate];
        }

        emit AppointmentRevoked(appointmentId, msg.sender);
    }

    function canActFor(address delegate, address principal, bytes32 unitId) external view returns (bool) {
        uint256 appointmentId = activeAppointmentOf[principal][delegate];
        if (appointmentId == 0) return false;

        Appointment storage appointment = appointments[appointmentId];
        if (!appointment.active || appointment.validUntil < block.timestamp) return false;
        return appointment.unitId == bytes32(0) || appointment.unitId == unitId;
    }
}

contract ServiceStatusRegistry is ArmyAdministrativeAccess {
    enum ServiceStatus {
        Available,
        OnDuty,
        Leave,
        Medical,
        Training,
        Detached,
        Suspended,
        Missing,
        Discharged
    }

    struct StatusRecord {
        ServiceStatus status;
        bytes32 reasonHash;
        uint64 since;
        uint64 until;
        address setBy;
        bool active;
    }

    mapping(address account => StatusRecord) public currentStatusOf;

    event ServiceStatusSet(
        address indexed account,
        ServiceStatus indexed status,
        bytes32 indexed reasonHash,
        uint64 until,
        address setBy
    );

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function setServiceStatus(
        address account,
        ServiceStatus status,
        bytes32 reasonHash,
        uint64 until
    ) external {
        if (account == address(0)) revert ZeroAddress();
        if (!_isRankHolder(account)) revert ArmyRankHolderRequired();
        if (!_canSetStatus(account, status)) revert NotAuthorized();
        if (until != 0 && until <= block.timestamp) revert InvalidInput();

        currentStatusOf[account] = StatusRecord({
            status: status,
            reasonHash: reasonHash,
            since: uint64(block.timestamp),
            until: until,
            setBy: msg.sender,
            active: true
        });

        emit ServiceStatusSet(account, status, reasonHash, until, msg.sender);
    }

    function effectiveStatusOf(address account) external view returns (ServiceStatus) {
        StatusRecord storage record = currentStatusOf[account];
        if (!record.active) return ServiceStatus.Available;
        if (record.until != 0 && record.until < block.timestamp) return ServiceStatus.Available;
        return record.status;
    }

    function _canSetStatus(address account, ServiceStatus status) internal view returns (bool) {
        if (status == ServiceStatus.Suspended || status == ServiceStatus.Discharged || status == ServiceStatus.Missing) {
            return _canAdminister(account, UkrainianArmyRanks.Rank.Major);
        }
        if (msg.sender == account) {
            return status == ServiceStatus.Available || status == ServiceStatus.OnDuty || status == ServiceStatus.Training;
        }
        return _canAdminister(account, UkrainianArmyRanks.Rank.Captain);
    }
}

contract DocumentRouting is ArmyAdministrativeAccess {
    enum Classification {
        Unclassified,
        Internal,
        Restricted,
        Confidential
    }

    enum FileState {
        Draft,
        Submitted,
        Endorsed,
        Returned,
        Approved,
        Rejected,
        Archived
    }

    struct StaffFile {
        address originator;
        address responsible;
        bytes32 unitId;
        bytes32 documentType;
        bytes32 dataHash;
        string uri;
        Classification classification;
        FileState state;
        uint64 dueAt;
        uint64 createdAt;
        uint64 closedAt;
    }

    uint256 private _nextFileId = 1;
    mapping(uint256 fileId => StaffFile) public files;
    mapping(uint256 fileId => mapping(address account => bool)) public acknowledgedBy;
    mapping(uint256 fileId => mapping(address account => bytes32)) public endorsementHashOf;

    event FileOpened(
        uint256 indexed fileId,
        address indexed originator,
        address indexed responsible,
        bytes32 unitId,
        bytes32 documentType
    );
    event FileAcknowledged(uint256 indexed fileId, address indexed account);
    event FileEndorsed(uint256 indexed fileId, address indexed account, bytes32 endorsementHash);
    event FileRouted(uint256 indexed fileId, address indexed responsible, uint64 dueAt);
    event FileStateChanged(uint256 indexed fileId, FileState indexed state, address indexed actor);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function openFile(
        address responsible,
        bytes32 unitId,
        bytes32 documentType,
        bytes32 dataHash,
        string calldata uri,
        Classification classification,
        uint64 dueAt
    ) external onlyRankHolder returns (uint256 fileId) {
        if (responsible == address(0)) revert ZeroAddress();
        if (!_isRankHolder(responsible)) revert ArmyRankHolderRequired();
        if (dueAt != 0 && dueAt <= block.timestamp) revert InvalidInput();
        _requireClassificationAuthority(classification);

        fileId = _nextFileId++;
        files[fileId] = StaffFile({
            originator: msg.sender,
            responsible: responsible,
            unitId: unitId,
            documentType: documentType,
            dataHash: dataHash,
            uri: uri,
            classification: classification,
            state: FileState.Submitted,
            dueAt: dueAt,
            createdAt: uint64(block.timestamp),
            closedAt: 0
        });

        emit FileOpened(fileId, msg.sender, responsible, unitId, documentType);
    }

    function acknowledgeFile(uint256 fileId) external onlyRankHolder {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && msg.sender != staffFile.originator) {
            if (!_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) revert NotAuthorized();
        }

        acknowledgedBy[fileId][msg.sender] = true;
        emit FileAcknowledged(fileId, msg.sender);
    }

    function endorseFile(uint256 fileId, bytes32 endorsementHash) external onlyRankHolder {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = endorsementHash;
        staffFile.state = FileState.Endorsed;
        emit FileEndorsed(fileId, msg.sender, endorsementHash);
        emit FileStateChanged(fileId, FileState.Endorsed, msg.sender);
    }

    function routeFile(uint256 fileId, address responsible, uint64 dueAt) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (responsible == address(0)) revert ZeroAddress();
        if (!_isRankHolder(responsible)) revert ArmyRankHolderRequired();
        if (dueAt != 0 && dueAt <= block.timestamp) revert InvalidInput();
        if (msg.sender != staffFile.originator && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        staffFile.responsible = responsible;
        staffFile.dueAt = dueAt;
        staffFile.state = FileState.Submitted;

        emit FileRouted(fileId, responsible, dueAt);
    }

    function returnFile(uint256 fileId, bytes32 reasonHash) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = reasonHash;
        staffFile.state = FileState.Returned;
        emit FileStateChanged(fileId, FileState.Returned, msg.sender);
    }

    function closeFile(uint256 fileId, bool approved, bytes32 decisionHash) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.originator && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = decisionHash;
        staffFile.state = approved ? FileState.Approved : FileState.Rejected;
        staffFile.closedAt = uint64(block.timestamp);

        emit FileStateChanged(fileId, staffFile.state, msg.sender);
    }

    function archiveFile(uint256 fileId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        StaffFile storage staffFile = files[fileId];
        if (staffFile.state != FileState.Approved && staffFile.state != FileState.Rejected) revert InvalidState();

        staffFile.state = FileState.Archived;
        emit FileStateChanged(fileId, FileState.Archived, msg.sender);
    }

    function _isOpen(FileState state) internal pure returns (bool) {
        return state == FileState.Submitted || state == FileState.Endorsed || state == FileState.Returned;
    }

    function _requireClassificationAuthority(Classification classification) internal view {
        if (classification == Classification.Confidential) {
            _requireRankAtLeast(msg.sender, UkrainianArmyRanks.Rank.Captain);
        } else if (classification == Classification.Restricted) {
            _requireRankAtLeast(msg.sender, UkrainianArmyRanks.Rank.Sergeant);
        }
    }
}

contract PropertyBook is ArmyAdministrativeAccess {
    enum CustodyState {
        Registered,
        TransferPending,
        InCustody,
        WrittenOff
    }

    struct PropertyItem {
        bytes32 itemType;
        bytes32 serialHash;
        bytes32 metadataHash;
        address custodian;
        address pendingCustodian;
        CustodyState state;
        uint64 registeredAt;
        uint64 updatedAt;
    }

    uint256 private _nextItemId = 1;
    mapping(uint256 itemId => PropertyItem) public items;

    event PropertyRegistered(uint256 indexed itemId, bytes32 indexed itemType, address indexed custodian);
    event CustodyTransferStarted(uint256 indexed itemId, address indexed from, address indexed to);
    event CustodyAccepted(uint256 indexed itemId, address indexed custodian);
    event PropertyWrittenOff(uint256 indexed itemId, address indexed actor, bytes32 reasonHash);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function registerProperty(
        bytes32 itemType,
        bytes32 serialHash,
        bytes32 metadataHash,
        address custodian
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 itemId) {
        if (custodian == address(0)) revert ZeroAddress();
        if (!_isRankHolder(custodian)) revert ArmyRankHolderRequired();

        itemId = _nextItemId++;
        items[itemId] = PropertyItem({
            itemType: itemType,
            serialHash: serialHash,
            metadataHash: metadataHash,
            custodian: custodian,
            pendingCustodian: address(0),
            state: CustodyState.Registered,
            registeredAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp)
        });

        emit PropertyRegistered(itemId, itemType, custodian);
    }

    function startCustodyTransfer(uint256 itemId, address nextCustodian) external {
        PropertyItem storage item = items[itemId];
        if (item.custodian == address(0) || item.state == CustodyState.WrittenOff) revert InvalidState();
        if (nextCustodian == address(0)) revert ZeroAddress();
        if (!_isRankHolder(nextCustodian)) revert ArmyRankHolderRequired();
        if (msg.sender != item.custodian && !_canAdminister(item.custodian, UkrainianArmyRanks.Rank.Sergeant)) {
            revert NotAuthorized();
        }

        item.pendingCustodian = nextCustodian;
        item.state = CustodyState.TransferPending;
        item.updatedAt = uint64(block.timestamp);

        emit CustodyTransferStarted(itemId, item.custodian, nextCustodian);
    }

    function acceptCustody(uint256 itemId) external {
        PropertyItem storage item = items[itemId];
        if (item.state != CustodyState.TransferPending || item.pendingCustodian != msg.sender) revert InvalidState();

        item.custodian = msg.sender;
        item.pendingCustodian = address(0);
        item.state = CustodyState.InCustody;
        item.updatedAt = uint64(block.timestamp);

        emit CustodyAccepted(itemId, msg.sender);
    }

    function writeOffProperty(uint256 itemId, bytes32 reasonHash) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        PropertyItem storage item = items[itemId];
        if (item.custodian == address(0) || item.state == CustodyState.WrittenOff) revert InvalidState();

        item.state = CustodyState.WrittenOff;
        item.pendingCustodian = address(0);
        item.updatedAt = uint64(block.timestamp);

        emit PropertyWrittenOff(itemId, msg.sender, reasonHash);
    }
}

// -----------------------------------------------------------------------------
// Source: contracts/documents/ArmyDocuments.sol
// -----------------------------------------------------------------------------

abstract contract ArmyDocumentAccess is Ownable {
    UkrainianArmyRanks public immutable army;

    error ArmyRankRequired(UkrainianArmyRanks.Rank minimumRank);
    error ArmyRankHolderRequired();
    error SuperiorRequired();
    error NotDocumentParty();
    error InvalidState();
    error ZeroAddress();

    constructor(UkrainianArmyRanks army_, address initialOwner) Ownable(initialOwner) {
        if (address(army_) == address(0)) revert ZeroAddress();
        army = army_;
    }

    modifier onlyRankHolder() {
        if (army.highestRankOf(msg.sender) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();
        _;
    }

    modifier onlyRankAtLeast(UkrainianArmyRanks.Rank minimumRank) {
        if (uint8(army.highestRankOf(msg.sender)) < uint8(minimumRank)) revert ArmyRankRequired(minimumRank);
        _;
    }

    function _requireSuperiorTo(address account) internal view {
        if (uint8(army.highestRankOf(msg.sender)) <= uint8(army.highestRankOf(account))) revert SuperiorRequired();
    }
}

contract IdentityDocuments is ArmyDocumentAccess {
    struct IdentityDocument {
        address subject;
        uint256 rankTokenId;
        bytes32 dataHash;
        string uri;
        bool active;
        address issuedBy;
        uint64 issuedAt;
    }

    uint256 private _nextDocumentId = 1;
    mapping(uint256 documentId => IdentityDocument) public documents;

    event IdentityIssued(uint256 indexed documentId, address indexed subject, uint256 indexed rankTokenId);
    event IdentityRevoked(uint256 indexed documentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueIdentity(
        address subject,
        uint256 rankTokenId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 documentId) {
        if (subject == address(0)) revert ZeroAddress();
        if (army.ownerOf(rankTokenId) != subject) revert NotDocumentParty();

        documentId = _nextDocumentId++;
        documents[documentId] = IdentityDocument({
            subject: subject,
            rankTokenId: rankTokenId,
            dataHash: dataHash,
            uri: uri,
            active: true,
            issuedBy: msg.sender,
            issuedAt: uint64(block.timestamp)
        });

        emit IdentityIssued(documentId, subject, rankTokenId);
    }

    function revokeIdentity(uint256 documentId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain) {
        IdentityDocument storage document = documents[documentId];
        if (!document.active) revert InvalidState();

        document.active = false;
        emit IdentityRevoked(documentId, msg.sender);
    }
}

contract Certificates is ArmyDocumentAccess {
    struct Certificate {
        address subject;
        bytes32 certificateType;
        bytes32 dataHash;
        string uri;
        bool active;
        address issuedBy;
        uint64 issuedAt;
    }

    uint256 private _nextCertificateId = 1;
    mapping(uint256 certificateId => Certificate) public certificates;

    event CertificateIssued(uint256 indexed certificateId, address indexed subject, bytes32 indexed certificateType);
    event CertificateVoided(uint256 indexed certificateId, address indexed voidedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueCertificate(
        address subject,
        bytes32 certificateType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 certificateId) {
        if (subject == address(0)) revert ZeroAddress();
        if (army.highestRankOf(subject) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        certificateId = _nextCertificateId++;
        certificates[certificateId] = Certificate({
            subject: subject,
            certificateType: certificateType,
            dataHash: dataHash,
            uri: uri,
            active: true,
            issuedBy: msg.sender,
            issuedAt: uint64(block.timestamp)
        });

        emit CertificateIssued(certificateId, subject, certificateType);
    }

    function voidCertificate(uint256 certificateId) external {
        Certificate storage certificate = certificates[certificateId];
        if (!certificate.active) revert InvalidState();
        if (msg.sender != certificate.issuedBy) {
            if (uint8(army.highestRankOf(msg.sender)) < uint8(UkrainianArmyRanks.Rank.Captain)) {
                revert ArmyRankRequired(UkrainianArmyRanks.Rank.Captain);
            }
        }

        certificate.active = false;
        emit CertificateVoided(certificateId, msg.sender);
    }
}

contract Reports is ArmyDocumentAccess {
    enum ReviewState {
        Submitted,
        Accepted,
        Rejected
    }

    struct Report {
        address author;
        bytes32 reportType;
        bytes32 dataHash;
        string uri;
        ReviewState state;
        address reviewedBy;
        bytes32 reviewHash;
        uint64 submittedAt;
        uint64 reviewedAt;
    }

    uint256 private _nextReportId = 1;
    mapping(uint256 reportId => Report) public reports;

    event ReportSubmitted(uint256 indexed reportId, address indexed author, bytes32 indexed reportType);
    event ReportReviewed(uint256 indexed reportId, address indexed reviewer, ReviewState state);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function submitReport(
        bytes32 reportType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankHolder returns (uint256 reportId) {
        reportId = _nextReportId++;
        reports[reportId] = Report({
            author: msg.sender,
            reportType: reportType,
            dataHash: dataHash,
            uri: uri,
            state: ReviewState.Submitted,
            reviewedBy: address(0),
            reviewHash: bytes32(0),
            submittedAt: uint64(block.timestamp),
            reviewedAt: 0
        });

        emit ReportSubmitted(reportId, msg.sender, reportType);
    }

    function reviewReport(
        uint256 reportId,
        bool accepted,
        bytes32 reviewHash
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        Report storage report = reports[reportId];
        if (report.state != ReviewState.Submitted) revert InvalidState();

        report.state = accepted ? ReviewState.Accepted : ReviewState.Rejected;
        report.reviewedBy = msg.sender;
        report.reviewHash = reviewHash;
        report.reviewedAt = uint64(block.timestamp);

        emit ReportReviewed(reportId, msg.sender, report.state);
    }
}

contract Orders is ArmyDocumentAccess {
    enum OrderState {
        Issued,
        Acknowledged,
        Executed,
        Cancelled
    }

    struct Order {
        address issuer;
        address recipient;
        bytes32 unitId;
        bytes32 dataHash;
        string uri;
        OrderState state;
        uint64 issuedAt;
        uint64 acknowledgedAt;
        uint64 closedAt;
    }

    uint256 private _nextOrderId = 1;
    mapping(uint256 orderId => Order) public orders;

    event OrderIssued(uint256 indexed orderId, address indexed issuer, address indexed recipient, bytes32 unitId);
    event OrderAcknowledged(uint256 indexed orderId, address indexed recipient);
    event OrderClosed(uint256 indexed orderId, address indexed closedBy, OrderState state);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueOrder(
        address recipient,
        bytes32 unitId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 orderId) {
        if (recipient != address(0)) _requireSuperiorTo(recipient);

        orderId = _nextOrderId++;
        orders[orderId] = Order({
            issuer: msg.sender,
            recipient: recipient,
            unitId: unitId,
            dataHash: dataHash,
            uri: uri,
            state: OrderState.Issued,
            issuedAt: uint64(block.timestamp),
            acknowledgedAt: 0,
            closedAt: 0
        });

        emit OrderIssued(orderId, msg.sender, recipient, unitId);
    }

    function acknowledgeOrder(uint256 orderId) external onlyRankHolder {
        Order storage order = orders[orderId];
        if (order.state != OrderState.Issued) revert InvalidState();
        if (order.recipient != address(0) && order.recipient != msg.sender) revert NotDocumentParty();

        order.state = OrderState.Acknowledged;
        order.acknowledgedAt = uint64(block.timestamp);

        emit OrderAcknowledged(orderId, msg.sender);
    }

    function closeOrder(uint256 orderId, bool executed) external {
        Order storage order = orders[orderId];
        if (order.state != OrderState.Issued && order.state != OrderState.Acknowledged) revert InvalidState();
        if (msg.sender != order.issuer) _requireSuperiorTo(order.issuer);

        order.state = executed ? OrderState.Executed : OrderState.Cancelled;
        order.closedAt = uint64(block.timestamp);

        emit OrderClosed(orderId, msg.sender, order.state);
    }
}

contract CombatLogs is ArmyDocumentAccess {
    struct CombatLog {
        address author;
        bytes32 operationId;
        bytes32 dataHash;
        string uri;
        bool verified;
        address verifiedBy;
        uint64 createdAt;
        uint64 verifiedAt;
    }

    uint256 private _nextLogId = 1;
    mapping(uint256 logId => CombatLog) public logs;

    event CombatLogAdded(uint256 indexed logId, address indexed author, bytes32 indexed operationId);
    event CombatLogVerified(uint256 indexed logId, address indexed verifiedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function addCombatLog(
        bytes32 operationId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 logId) {
        logId = _nextLogId++;
        logs[logId] = CombatLog({
            author: msg.sender,
            operationId: operationId,
            dataHash: dataHash,
            uri: uri,
            verified: false,
            verifiedBy: address(0),
            createdAt: uint64(block.timestamp),
            verifiedAt: 0
        });

        emit CombatLogAdded(logId, msg.sender, operationId);
    }

    function verifyCombatLog(uint256 logId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        CombatLog storage logEntry = logs[logId];
        if (logEntry.verified) revert InvalidState();

        logEntry.verified = true;
        logEntry.verifiedBy = msg.sender;
        logEntry.verifiedAt = uint64(block.timestamp);

        emit CombatLogVerified(logId, msg.sender);
    }
}

contract HandoverActs is ArmyDocumentAccess {
    struct HandoverAct {
        address from;
        address to;
        bytes32 assetHash;
        string uri;
        bool fromSigned;
        bool toSigned;
        bool closed;
        address closedBy;
        uint64 createdAt;
        uint64 closedAt;
    }

    uint256 private _nextActId = 1;
    mapping(uint256 actId => HandoverAct) public acts;

    event HandoverCreated(uint256 indexed actId, address indexed from, address indexed to);
    event HandoverSigned(uint256 indexed actId, address indexed signer);
    event HandoverClosed(uint256 indexed actId, address indexed closedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function createHandover(
        address from,
        address to,
        bytes32 assetHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 actId) {
        if (from == address(0) || to == address(0)) revert ZeroAddress();
        if (army.highestRankOf(from) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();
        if (army.highestRankOf(to) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        actId = _nextActId++;
        acts[actId] = HandoverAct({
            from: from,
            to: to,
            assetHash: assetHash,
            uri: uri,
            fromSigned: false,
            toSigned: false,
            closed: false,
            closedBy: address(0),
            createdAt: uint64(block.timestamp),
            closedAt: 0
        });

        emit HandoverCreated(actId, from, to);
    }

    function signHandover(uint256 actId) external {
        HandoverAct storage act = acts[actId];
        if (act.closed) revert InvalidState();

        if (msg.sender == act.from) {
            act.fromSigned = true;
        } else if (msg.sender == act.to) {
            act.toSigned = true;
        } else {
            revert NotDocumentParty();
        }

        emit HandoverSigned(actId, msg.sender);
    }

    function closeHandover(uint256 actId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        HandoverAct storage act = acts[actId];
        if (act.closed || !act.fromSigned || !act.toSigned) revert InvalidState();

        act.closed = true;
        act.closedBy = msg.sender;
        act.closedAt = uint64(block.timestamp);

        emit HandoverClosed(actId, msg.sender);
    }
}

contract Invoices is ArmyDocumentAccess {
    enum InvoiceState {
        Submitted,
        Approved,
        Rejected,
        Paid
    }

    struct Invoice {
        address submitter;
        address vendor;
        uint256 amount;
        bytes32 currency;
        bytes32 dataHash;
        string uri;
        InvoiceState state;
        address approvedBy;
        address paidBy;
        uint64 submittedAt;
    }

    uint256 private _nextInvoiceId = 1;
    mapping(uint256 invoiceId => Invoice) public invoices;

    event InvoiceSubmitted(uint256 indexed invoiceId, address indexed submitter, address indexed vendor, uint256 amount);
    event InvoiceReviewed(uint256 indexed invoiceId, address indexed reviewer, InvoiceState state);
    event InvoicePaid(uint256 indexed invoiceId, address indexed paidBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function submitInvoice(
        address vendor,
        uint256 amount,
        bytes32 currency,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankHolder returns (uint256 invoiceId) {
        if (vendor == address(0)) revert ZeroAddress();

        invoiceId = _nextInvoiceId++;
        invoices[invoiceId] = Invoice({
            submitter: msg.sender,
            vendor: vendor,
            amount: amount,
            currency: currency,
            dataHash: dataHash,
            uri: uri,
            state: InvoiceState.Submitted,
            approvedBy: address(0),
            paidBy: address(0),
            submittedAt: uint64(block.timestamp)
        });

        emit InvoiceSubmitted(invoiceId, msg.sender, vendor, amount);
    }

    function reviewInvoice(uint256 invoiceId, bool approved)
        external
        onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain)
    {
        Invoice storage invoice = invoices[invoiceId];
        if (invoice.state != InvoiceState.Submitted) revert InvalidState();

        invoice.state = approved ? InvoiceState.Approved : InvoiceState.Rejected;
        invoice.approvedBy = msg.sender;

        emit InvoiceReviewed(invoiceId, msg.sender, invoice.state);
    }

    function markInvoicePaid(uint256 invoiceId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        Invoice storage invoice = invoices[invoiceId];
        if (invoice.state != InvoiceState.Approved) revert InvalidState();

        invoice.state = InvoiceState.Paid;
        invoice.paidBy = msg.sender;

        emit InvoicePaid(invoiceId, msg.sender);
    }
}

contract LegalDocuments is ArmyDocumentAccess {
    struct LegalDocument {
        address subject;
        bytes32 documentType;
        bytes32 dataHash;
        string uri;
        bool active;
        address registeredBy;
        uint64 registeredAt;
    }

    uint256 private _nextLegalDocumentId = 1;
    mapping(uint256 documentId => LegalDocument) public legalDocuments;

    event LegalDocumentRegistered(uint256 indexed documentId, address indexed subject, bytes32 indexed documentType);
    event LegalDocumentRevoked(uint256 indexed documentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function registerLegalDocument(
        address subject,
        bytes32 documentType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) returns (uint256 documentId) {
        if (subject == address(0)) revert ZeroAddress();

        documentId = _nextLegalDocumentId++;
        legalDocuments[documentId] = LegalDocument({
            subject: subject,
            documentType: documentType,
            dataHash: dataHash,
            uri: uri,
            active: true,
            registeredBy: msg.sender,
            registeredAt: uint64(block.timestamp)
        });

        emit LegalDocumentRegistered(documentId, subject, documentType);
    }

    function revokeLegalDocument(uint256 documentId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.General) {
        LegalDocument storage document = legalDocuments[documentId];
        if (!document.active) revert InvalidState();

        document.active = false;
        emit LegalDocumentRevoked(documentId, msg.sender);
    }
}

contract Awards is ArmyDocumentAccess, ERC721 {
    struct Award {
        address recipient;
        bytes32 awardType;
        bytes32 dataHash;
        string uri;
        address nominatedBy;
        address approvedBy;
        bool approved;
    }

    uint256 private _nextAwardId = 1;
    mapping(uint256 awardId => Award) public awards;

    event AwardNominated(uint256 indexed awardId, address indexed recipient, bytes32 indexed awardType);
    event AwardApproved(uint256 indexed awardId, address indexed approvedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner)
        ArmyDocumentAccess(army_, initialOwner)
        ERC721("Ukrainian Army Award", "UAAWD")
    {}

    function nominateAward(
        address recipient,
        bytes32 awardType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 awardId) {
        if (recipient == address(0)) revert ZeroAddress();
        if (army.highestRankOf(recipient) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        awardId = _nextAwardId++;
        awards[awardId] = Award({
            recipient: recipient,
            awardType: awardType,
            dataHash: dataHash,
            uri: uri,
            nominatedBy: msg.sender,
            approvedBy: address(0),
            approved: false
        });

        emit AwardNominated(awardId, recipient, awardType);
    }

    function approveAward(uint256 awardId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain) {
        Award storage award = awards[awardId];
        if (award.approved || award.recipient == address(0)) revert InvalidState();

        award.approved = true;
        award.approvedBy = msg.sender;
        _safeMint(award.recipient, awardId);

        emit AwardApproved(awardId, msg.sender);
    }

    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        return awards[tokenId].uri;
    }

    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address previousOwner)
    {
        previousOwner = _ownerOf(tokenId);
        if (previousOwner != address(0) && to != address(0)) revert InvalidState();
        return super._update(to, tokenId, auth);
    }
}

