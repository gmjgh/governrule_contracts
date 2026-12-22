// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";

/// @title RecordRegistry
/// @notice Append-only, non-repudiable log of organisational events: decisions, decrees, minutes, diplomas,
/// certificates, contracts, reports. Each record stores a content hash and a URI (the document itself stays off
/// chain), the unit it belongs to, who issued it and when. Records are never edited: a correction is a new record
/// that amends the old one, and a withdrawal is a revocation that keeps the original visible.
/// @dev Issuing rights are per record type: role = keccak256(abi.encode("ISSUER", recordType)). Co-signatures let
/// several officials (for example a secretary and a rector) put their names on the same record.
contract RecordRegistry is GovernedUpgradeable, HistoryWriter {
    struct Record {
        bytes32 recordType;
        bytes32 unitId;
        address issuer;
        uint64 issuedAt;
        uint64 blockNumber;
        bytes32 contentHash;
        uint256 amends; // 0 if none
        uint256 sourceProposalId; // decision that produced it, 0 if none
        bool revoked;
        string uri;
    }

    uint256 public recordCount;
    mapping(uint256 recordId => Record) private _records;
    mapping(uint256 recordId => address[]) private _signers;
    mapping(uint256 recordId => mapping(address => bool)) public hasSigned;
    mapping(bytes32 contentHash => uint256[]) private _byHash;
    mapping(bytes32 recordType => mapping(bytes32 unitId => uint256[])) private _byTypeAndUnit;

    event RecordIssued(
        uint256 indexed recordId,
        bytes32 indexed recordType,
        bytes32 indexed unitId,
        address issuer,
        bytes32 contentHash,
        uint256 amends,
        uint256 sourceProposalId,
        string uri
    );
    event RecordSigned(uint256 indexed recordId, address indexed signer);
    event RecordRevoked(uint256 indexed recordId, address indexed by, bytes32 reasonHash);

    error UnknownRecord(uint256 recordId);
    error AlreadyRevoked(uint256 recordId);
    error AlreadySigned(uint256 recordId);
    error EmptyHash();

    function initialize(address admin) external initializer {
        __Governed_init(admin);
    }

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    function issuerRole(bytes32 recordType) public pure returns (bytes32) {
        return keccak256(abi.encode("ISSUER", recordType));
    }

    function issue(
        bytes32 recordType,
        bytes32 unitId,
        bytes32 contentHash,
        string calldata uri,
        uint256 amends,
        uint256 sourceProposalId
    ) external onlyRole(issuerRole(recordType)) returns (uint256 recordId) {
        if (contentHash == bytes32(0)) revert EmptyHash();
        if (amends != 0 && amends > recordCount) revert UnknownRecord(amends);
        recordId = ++recordCount;
        _records[recordId] = Record({
            recordType: recordType,
            unitId: unitId,
            issuer: _msgSender(),
            issuedAt: uint64(block.timestamp),
            blockNumber: uint64(block.number),
            contentHash: contentHash,
            amends: amends,
            sourceProposalId: sourceProposalId,
            revoked: false,
            uri: uri
        });
        _byHash[contentHash].push(recordId);
        _byTypeAndUnit[recordType][unitId].push(recordId);
        emit RecordIssued(recordId, recordType, unitId, _msgSender(), contentHash, amends, sourceProposalId, uri);
        _logHistory(
            keccak256("record.issued"),
            bytes32(recordId),
            recordType,
            _keys2(_accountKey(_msgSender()), _unitKey(unitId))
        );
    }

    /// @notice Adds the caller's name to a record. Any issuer of that record type may co-sign.
    function sign(uint256 recordId) external {
        Record storage r = _get(recordId);
        _checkRole(issuerRole(r.recordType));
        if (hasSigned[recordId][_msgSender()]) revert AlreadySigned(recordId);
        hasSigned[recordId][_msgSender()] = true;
        _signers[recordId].push(_msgSender());
        emit RecordSigned(recordId, _msgSender());
        _logHistory(
            keccak256("record.signed"),
            bytes32(recordId),
            r.recordType,
            _keys2(_accountKey(_msgSender()), _unitKey(r.unitId))
        );
    }

    function revoke(uint256 recordId, bytes32 reasonHash) external {
        Record storage r = _get(recordId);
        _checkRole(issuerRole(r.recordType));
        if (r.revoked) revert AlreadyRevoked(recordId);
        r.revoked = true;
        emit RecordRevoked(recordId, _msgSender(), reasonHash);
        _logHistory(
            keccak256("record.revoked"),
            bytes32(recordId),
            reasonHash,
            _keys2(_accountKey(_msgSender()), _unitKey(r.unitId))
        );
    }

    function getRecord(uint256 recordId) external view returns (Record memory) {
        return _records[recordId];
    }

    function signersOf(uint256 recordId) external view returns (address[] memory) {
        return _signers[recordId];
    }

    /// @notice Checks a document: returns the records that registered this exact content hash.
    function recordsByHash(bytes32 contentHash) external view returns (uint256[] memory) {
        return _byHash[contentHash];
    }

    function recordsOf(bytes32 recordType, bytes32 unitId) external view returns (uint256[] memory) {
        return _byTypeAndUnit[recordType][unitId];
    }

    function _get(uint256 recordId) internal view returns (Record storage r) {
        r = _records[recordId];
        if (r.issuedAt == 0) revert UnknownRecord(recordId);
    }
}
