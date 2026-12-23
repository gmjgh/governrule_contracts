// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";

/// @title MandateRegistry
/// @notice Who holds which office, where and for how long: a rector, a dean, a head of department, a council
/// chair, a CEO, a board member. Mandates have a start, an end and term limits, and every appointment and early
/// end stays on record. Other modules can ask `holdsOffice` to decide who may act.
contract MandateRegistry is GovernedUpgradeable, HistoryWriter {
    bytes32 public constant APPOINTER_ROLE = keccak256("APPOINTER_ROLE");

    struct Mandate {
        bytes32 unitId;
        bytes32 officeId;
        address holder;
        uint64 startsAt;
        uint64 endsAt; // 0 = open-ended
        uint64 endedEarlyAt; // 0 = not ended early
        uint256 sourceRecordId; // e.g. the election result or appointment order in RecordRegistry
    }

    struct OfficeRules {
        uint64 maxTermSeconds; // 0 = no limit
        uint8 maxTerms; // 0 = no limit
        bool singleHolder; // only one holder at a time
    }

    uint256 public mandateCount;
    mapping(uint256 mandateId => Mandate) private _mandates;
    mapping(bytes32 unitId => mapping(bytes32 officeId => OfficeRules)) public officeRules;
    mapping(bytes32 unitId => mapping(bytes32 officeId => uint256[])) private _history;
    mapping(bytes32 unitId => mapping(bytes32 officeId => mapping(address holder => uint8))) public termsServed;

    event OfficeRulesSet(bytes32 indexed unitId, bytes32 indexed officeId, OfficeRules rules);
    event Appointed(
        uint256 indexed mandateId,
        bytes32 indexed unitId,
        bytes32 indexed officeId,
        address holder,
        uint64 startsAt,
        uint64 endsAt,
        uint256 sourceRecordId
    );
    event EndedEarly(uint256 indexed mandateId, bytes32 reasonHash);

    error TermTooLong();
    error TermLimitReached();
    error OfficeOccupied(uint256 mandateId);
    error UnknownMandate(uint256 mandateId);
    error InvalidPeriod();
    error ZeroHolder();
    error MandateAlreadyOver(uint256 mandateId);

    function initialize(address admin) external initializer {
        __Governed_init(admin);
        _grantRole(APPOINTER_ROLE, admin);
    }

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    function setOfficeRules(bytes32 unitId, bytes32 officeId, OfficeRules calldata rules)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        officeRules[unitId][officeId] = rules;
        emit OfficeRulesSet(unitId, officeId, rules);
    }

    function appoint(
        bytes32 unitId,
        bytes32 officeId,
        address holder,
        uint64 startsAt,
        uint64 endsAt,
        uint256 sourceRecordId
    ) external onlyRole(APPOINTER_ROLE) returns (uint256 mandateId) {
        if (holder == address(0)) revert ZeroHolder(); // such a mandate could never be ended: endEarly needs a holder
        if (endsAt != 0 && endsAt <= startsAt) revert InvalidPeriod();
        OfficeRules memory rules = officeRules[unitId][officeId];
        if (rules.maxTermSeconds != 0 && (endsAt == 0 || endsAt - startsAt > rules.maxTermSeconds)) {
            revert TermTooLong();
        }
        if (rules.maxTerms != 0 && termsServed[unitId][officeId][holder] >= rules.maxTerms) revert TermLimitReached();
        if (rules.singleHolder) {
            uint256[] storage past = _history[unitId][officeId];
            for (uint256 i = past.length; i > 0; --i) {
                Mandate storage m = _mandates[past[i - 1]];
                if (_overlaps(m, startsAt, endsAt)) revert OfficeOccupied(past[i - 1]);
            }
        }
        mandateId = ++mandateCount;
        _mandates[mandateId] = Mandate(unitId, officeId, holder, startsAt, endsAt, 0, sourceRecordId);
        _history[unitId][officeId].push(mandateId);
        termsServed[unitId][officeId][holder] += 1;
        emit Appointed(mandateId, unitId, officeId, holder, startsAt, endsAt, sourceRecordId);
        _logHistory(
            keccak256("mandate.appointed"), bytes32(mandateId), officeId, _keys2(_accountKey(holder), _unitKey(unitId))
        );
    }

    function endEarly(uint256 mandateId, bytes32 reasonHash) external onlyRole(APPOINTER_ROLE) {
        Mandate storage m = _mandates[mandateId];
        if (m.holder == address(0)) revert UnknownMandate(mandateId);
        // the end is recorded once: a second call would move it later and rewrite the history
        if (m.endedEarlyAt != 0 || (m.endsAt != 0 && block.timestamp >= m.endsAt)) revert MandateAlreadyOver(mandateId);
        m.endedEarlyAt = uint64(block.timestamp);
        emit EndedEarly(mandateId, reasonHash);
        _logHistory(
            keccak256("mandate.ended"),
            bytes32(mandateId),
            m.officeId,
            _keys2(_accountKey(m.holder), _unitKey(m.unitId))
        );
    }

    function holdsOffice(address account, bytes32 unitId, bytes32 officeId) external view returns (bool) {
        return holdsOfficeAt(account, unitId, officeId, uint64(block.timestamp));
    }

    function holdsOfficeAt(address account, bytes32 unitId, bytes32 officeId, uint64 time) public view returns (bool) {
        uint256[] storage ids = _history[unitId][officeId];
        for (uint256 i = ids.length; i > 0; --i) {
            Mandate storage m = _mandates[ids[i - 1]];
            if (m.holder == account && _activeAt(m, time)) return true;
        }
        return false;
    }

    function currentHolders(bytes32 unitId, bytes32 officeId) external view returns (address[] memory holders) {
        uint256[] storage ids = _history[unitId][officeId];
        address[] memory tmp = new address[](ids.length);
        uint256 n;
        for (uint256 i = 0; i < ids.length; ++i) {
            Mandate storage m = _mandates[ids[i]];
            if (_activeAt(m, uint64(block.timestamp))) tmp[n++] = m.holder;
        }
        holders = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            holders[i] = tmp[i];
        }
    }

    function getMandate(uint256 mandateId) external view returns (Mandate memory) {
        return _mandates[mandateId];
    }

    function history(bytes32 unitId, bytes32 officeId) external view returns (uint256[] memory) {
        return _history[unitId][officeId];
    }

    function _activeAt(Mandate storage m, uint64 time) internal view returns (bool) {
        if (time < m.startsAt) return false;
        if (m.endsAt != 0 && time >= m.endsAt) return false;
        if (m.endedEarlyAt != 0 && time >= m.endedEarlyAt) return false;
        return true;
    }

    function _overlaps(Mandate storage m, uint64 startsAt, uint64 endsAt) internal view returns (bool) {
        uint64 mEnd = m.endedEarlyAt != 0 && (m.endsAt == 0 || m.endedEarlyAt < m.endsAt) ? m.endedEarlyAt : m.endsAt;
        bool startsBeforeOtherEnds = mEnd == 0 || startsAt < mEnd;
        bool endsAfterOtherStarts = endsAt == 0 || endsAt > m.startsAt;
        return startsBeforeOtherEnds && endsAfterOtherStarts;
    }
}
