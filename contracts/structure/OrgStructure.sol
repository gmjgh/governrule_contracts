// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {IHierarchyTokenStructure} from "../interfaces/IHierarchyTokenStructure.sol";
import {IHierarchyTokenStructureSnapshots} from "../interfaces/IHierarchyTokenStructureSnapshots.sol";

/// @title OrgStructure
/// @notice Generic organisation tree for any industry: units (a university, an institute, a department, a council,
/// a board, a plant, a branch...) and the people enrolled in each unit under a membership group
/// (for a university: academic staff, other staff, students...).
/// @dev Membership, group head-counts and group quotas are checkpointed by block number, so votes can be counted
/// at a snapshot block. When a unit has quotas enabled, each group carries a fixed share of the unit's total
/// voting weight (for example 75% academic staff, 10% other staff, 15% students) and that share is split evenly
/// between the group's members. Without quotas every member weighs 1.
/// Other modules (voting, records, mandates, budgets) read membership from here, so the same structure serves
/// any kind of decision, not only votes. Upgradeable (UUPS); upgrades need UPGRADER_ROLE (give it to governance).
contract OrgStructure is
    Initializable,
    AccessControlUpgradeable,
    UUPSUpgradeable,
    IHierarchyTokenStructure,
    IHierarchyTokenStructureSnapshots
{
    using Checkpoints for Checkpoints.Trace256;

    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    uint256 public constant BPS = 10_000;
    uint256 public constant WEIGHT_SCALE = 1e18;
    /// @dev Group 0 means "not a member". Groups 1..MAX_GROUP are usable.
    uint8 public constant MAX_GROUP = 7;

    struct Unit {
        bytes32 parent;
        uint8 kind;
        bool exists;
        bool active;
        string name;
        string metadataURI;
    }

    mapping(bytes32 unitId => Unit) private _units;
    bytes32[] private _unitIds;
    mapping(bytes32 unitId => bytes32[]) private _children;

    mapping(uint8 kind => string) public kindNames;
    mapping(uint8 group => string) public groupNames;

    mapping(bytes32 unitId => mapping(address account => Checkpoints.Trace256)) private _memberGroup;
    mapping(bytes32 unitId => mapping(uint8 group => Checkpoints.Trace256)) private _groupCount;
    mapping(bytes32 unitId => mapping(uint8 group => Checkpoints.Trace256)) private _groupQuotaBps;
    mapping(bytes32 unitId => Checkpoints.Trace256) private _quotasEnabled;

    mapping(bytes32 unitId => address[]) private _members;
    mapping(bytes32 unitId => mapping(address account => uint256)) private _memberIndexPlusOne;

    event KindNamed(uint8 indexed kind, string name);
    event GroupNamed(uint8 indexed group, string name);
    event UnitAdded(bytes32 indexed unitId, bytes32 indexed parent, uint8 kind, string name, string metadataURI);
    event UnitUpdated(bytes32 indexed unitId, string name, string metadataURI);
    event UnitStatusChanged(bytes32 indexed unitId, bool active);
    event MemberSet(bytes32 indexed unitId, address indexed account, uint8 previousGroup, uint8 group);
    event GroupQuotasSet(bytes32 indexed unitId, bool enabled, uint16[] quotasBps);

    error UnitExists(bytes32 unitId);
    error UnknownUnit(bytes32 unitId);
    error InvalidGroup(uint8 group);
    error InvalidQuotas();
    error ZeroAddress();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(REGISTRAR_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    // ------------------------------------------------------------------ configuration

    function setKindName(uint8 kind, string calldata name) external onlyRole(DEFAULT_ADMIN_ROLE) {
        kindNames[kind] = name;
        emit KindNamed(kind, name);
    }

    function setGroupName(uint8 group, string calldata name) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (group == 0 || group > MAX_GROUP) revert InvalidGroup(group);
        groupNames[group] = name;
        emit GroupNamed(group, name);
    }

    function addUnit(bytes32 unitId, bytes32 parent, uint8 kind, string calldata name, string calldata metadataURI)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (unitId == bytes32(0) || _units[unitId].exists) revert UnitExists(unitId);
        if (parent != bytes32(0) && !_units[parent].exists) revert UnknownUnit(parent);
        _units[unitId] = Unit({parent: parent, kind: kind, exists: true, active: true, name: name, metadataURI: metadataURI});
        _unitIds.push(unitId);
        if (parent != bytes32(0)) _children[parent].push(unitId);
        emit UnitAdded(unitId, parent, kind, name, metadataURI);
    }

    function updateUnit(bytes32 unitId, string calldata name, string calldata metadataURI)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        Unit storage u = _requireUnit(unitId);
        u.name = name;
        u.metadataURI = metadataURI;
        emit UnitUpdated(unitId, name, metadataURI);
    }

    function setUnitActive(bytes32 unitId, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _requireUnit(unitId).active = active;
        emit UnitStatusChanged(unitId, active);
    }

    /// @param quotasBps Index = group id (index 0 is ignored). With `enabled`, quotas of groups 1..MAX_GROUP must
    /// add up to exactly 10 000 basis points.
    function setGroupQuotas(bytes32 unitId, bool enabled, uint16[] calldata quotasBps)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        _requireUnit(unitId);
        if (quotasBps.length != uint256(MAX_GROUP) + 1) revert InvalidQuotas();
        uint256 sum;
        for (uint8 g = 1; g <= MAX_GROUP; ++g) {
            sum += quotasBps[g];
            _groupQuotaBps[unitId][g].push(block.number, quotasBps[g]);
        }
        if (enabled && sum != BPS) revert InvalidQuotas();
        _quotasEnabled[unitId].push(block.number, enabled ? 1 : 0);
        emit GroupQuotasSet(unitId, enabled, quotasBps);
    }

    // ------------------------------------------------------------------ enrolment

    /// @notice Enrol, move or remove (group 0) a member of a unit.
    function setMember(bytes32 unitId, address account, uint8 group) public onlyRole(REGISTRAR_ROLE) {
        _requireUnit(unitId);
        if (account == address(0)) revert ZeroAddress();
        if (group > MAX_GROUP) revert InvalidGroup(group);

        Checkpoints.Trace256 storage history = _memberGroup[unitId][account];
        uint8 previous = uint8(history.latest());
        if (previous == group) return;

        if (previous != 0) {
            Checkpoints.Trace256 storage oldCount = _groupCount[unitId][previous];
            oldCount.push(block.number, oldCount.latest() - 1);
        }
        if (group != 0) {
            Checkpoints.Trace256 storage newCount = _groupCount[unitId][group];
            newCount.push(block.number, newCount.latest() + 1);
        }
        history.push(block.number, group);

        if (previous == 0) {
            _members[unitId].push(account);
            _memberIndexPlusOne[unitId][account] = _members[unitId].length;
        } else if (group == 0) {
            _removeFromList(unitId, account);
        }

        emit MemberSet(unitId, account, previous, group);
    }

    function setMembers(bytes32 unitId, address[] calldata accounts, uint8 group) external onlyRole(REGISTRAR_ROLE) {
        for (uint256 i = 0; i < accounts.length; ++i) {
            setMember(unitId, accounts[i], group);
        }
    }

    // ------------------------------------------------------------------ IHierarchyTokenStructure (current)

    function hasMember(address account, bytes32 contextId) external view returns (bool) {
        return _units[contextId].active && _memberGroup[contextId][account].latest() != 0;
    }

    function memberVotingWeight(address account, bytes32 contextId) external view returns (uint256) {
        if (!_units[contextId].active) return 0;
        return _weightAt(account, contextId, block.number);
    }

    function memberCount(bytes32 contextId) external view returns (uint256 count) {
        for (uint8 g = 1; g <= MAX_GROUP; ++g) {
            count += _groupCount[contextId][g].latest();
        }
    }

    function totalVotingWeight(bytes32 contextId) external view returns (uint256) {
        return _totalAt(contextId, block.number);
    }

    // ------------------------------------------------------------------ IHierarchyTokenStructureSnapshots

    function hasMemberAt(address account, bytes32 contextId, uint256 blockNumber) external view returns (bool) {
        return _memberGroup[contextId][account].upperLookupRecent(blockNumber) != 0;
    }

    function memberVotingWeightAt(address account, bytes32 contextId, uint256 blockNumber)
        external
        view
        returns (uint256)
    {
        return _weightAt(account, contextId, blockNumber);
    }

    function totalVotingWeightAt(bytes32 contextId, uint256 blockNumber) external view returns (uint256) {
        return _totalAt(contextId, blockNumber);
    }

    // ------------------------------------------------------------------ read API (lets the API work without a database)

    function getUnit(bytes32 unitId) external view returns (Unit memory) {
        return _units[unitId];
    }

    function unitCount() external view returns (uint256) {
        return _unitIds.length;
    }

    function unitIds(uint256 offset, uint256 limit) external view returns (bytes32[] memory page) {
        page = _slice32(_unitIds, offset, limit);
    }

    function childrenOf(bytes32 unitId) external view returns (bytes32[] memory) {
        return _children[unitId];
    }

    function groupOf(address account, bytes32 unitId) external view returns (uint8) {
        return uint8(_memberGroup[unitId][account].latest());
    }

    function groupOfAt(address account, bytes32 unitId, uint256 blockNumber) external view returns (uint8) {
        return uint8(_memberGroup[unitId][account].upperLookupRecent(blockNumber));
    }

    function groupCountAt(bytes32 unitId, uint8 group, uint256 blockNumber) external view returns (uint256) {
        return _groupCount[unitId][group].upperLookupRecent(blockNumber);
    }

    function quotasEnabled(bytes32 unitId) external view returns (bool) {
        return _quotasEnabled[unitId].latest() == 1;
    }

    function groupQuotaBps(bytes32 unitId, uint8 group) external view returns (uint256) {
        return _groupQuotaBps[unitId][group].latest();
    }

    function membersOf(bytes32 unitId, uint256 offset, uint256 limit)
        external
        view
        returns (address[] memory accounts, uint8[] memory groups)
    {
        address[] storage all = _members[unitId];
        uint256 end = offset + limit > all.length ? all.length : offset + limit;
        uint256 size = offset >= end ? 0 : end - offset;
        accounts = new address[](size);
        groups = new uint8[](size);
        for (uint256 i = 0; i < size; ++i) {
            accounts[i] = all[offset + i];
            groups[i] = uint8(_memberGroup[unitId][accounts[i]].latest());
        }
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == type(IHierarchyTokenStructure).interfaceId
            || interfaceId == type(IHierarchyTokenStructureSnapshots).interfaceId || super.supportsInterface(interfaceId);
    }

    // ------------------------------------------------------------------ internals

    function _weightAt(address account, bytes32 unitId, uint256 blockNumber) internal view returns (uint256) {
        uint8 group = uint8(_memberGroup[unitId][account].upperLookupRecent(blockNumber));
        if (group == 0) return 0;
        if (_quotasEnabled[unitId].upperLookupRecent(blockNumber) == 0) return 1;
        uint256 count = _groupCount[unitId][group].upperLookupRecent(blockNumber);
        if (count == 0) return 0;
        return _groupQuotaBps[unitId][group].upperLookupRecent(blockNumber) * WEIGHT_SCALE / count;
    }

    /// @dev Sums the exact per-member weights, so the total always equals the sum of what members can cast.
    function _totalAt(bytes32 unitId, uint256 blockNumber) internal view returns (uint256 total) {
        bool weighted = _quotasEnabled[unitId].upperLookupRecent(blockNumber) == 1;
        for (uint8 g = 1; g <= MAX_GROUP; ++g) {
            uint256 count = _groupCount[unitId][g].upperLookupRecent(blockNumber);
            if (count == 0) continue;
            if (weighted) {
                total += count * (_groupQuotaBps[unitId][g].upperLookupRecent(blockNumber) * WEIGHT_SCALE / count);
            } else {
                total += count;
            }
        }
    }

    function _requireUnit(bytes32 unitId) internal view returns (Unit storage unit_) {
        unit_ = _units[unitId];
        if (!unit_.exists) revert UnknownUnit(unitId);
    }

    function _removeFromList(bytes32 unitId, address account) internal {
        address[] storage list = _members[unitId];
        uint256 index = _memberIndexPlusOne[unitId][account] - 1;
        address last = list[list.length - 1];
        list[index] = last;
        _memberIndexPlusOne[unitId][last] = index + 1;
        list.pop();
        delete _memberIndexPlusOne[unitId][account];
    }

    function _slice32(bytes32[] storage all, uint256 offset, uint256 limit) internal view returns (bytes32[] memory page) {
        uint256 end = offset + limit > all.length ? all.length : offset + limit;
        uint256 size = offset >= end ? 0 : end - offset;
        page = new bytes32[](size);
        for (uint256 i = 0; i < size; ++i) {
            page[i] = all[offset + i];
        }
    }
}
