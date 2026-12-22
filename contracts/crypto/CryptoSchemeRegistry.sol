// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";

/// @title CryptoSchemeRegistry
/// @notice The ballot encryption schemes the organisation accepts. Encryption is replaceable: governance adds a new
/// scheme (stronger parameters, another assumption, or a hybrid of two), new elections choose it, and an old scheme
/// is retired. Elections pin the scheme they were created with, so a running election never changes under voters.
/// @dev A scheme id is keccak256 of its name, for example keccak256("lwe-regev-v1:n4096-q100"). paramsHash is
/// keccak256 of the scheme's canonical parameter description, which clients compare with their own code.
contract CryptoSchemeRegistry is GovernedUpgradeable {
    bytes32 public constant SCHEME_ADMIN_ROLE = keccak256("CRYPTO_SCHEME_ADMIN_ROLE");

    enum Status {
        None,
        /// usable for new elections
        Active,
        /// running elections may finish; no new elections
        Deprecated,
        /// a practical attack is known: no new ballots at all
        Broken
    }

    struct Scheme {
        string name;
        bytes32 paramsHash;
        string specURI;
        /// IBallotVerifier for the scheme's validity proofs; address(0) means ballots carry no proof (prototype)
        address verifier;
        Status status;
        uint64 addedAt;
        uint64 changedAt;
    }

    mapping(bytes32 schemeId => Scheme) private _schemes;
    bytes32[] public schemeIds;

    event SchemeAdded(bytes32 indexed schemeId, string name, bytes32 paramsHash, address verifier, string specURI);
    event SchemeStatusChanged(bytes32 indexed schemeId, Status status, bytes32 reasonHash);
    event VerifierChanged(bytes32 indexed schemeId, address verifier);

    error UnknownScheme(bytes32 schemeId);
    error SchemeExists(bytes32 schemeId);
    error InvalidScheme();

    function initialize(address admin) external initializer {
        __Governed_init(admin);
        _grantRole(SCHEME_ADMIN_ROLE, admin);
    }

    function addScheme(string calldata name, bytes32 paramsHash, address verifier, string calldata specURI)
        external
        onlyRole(SCHEME_ADMIN_ROLE)
        returns (bytes32 schemeId)
    {
        if (bytes(name).length == 0 || paramsHash == bytes32(0)) revert InvalidScheme();
        schemeId = keccak256(bytes(name));
        if (_schemes[schemeId].status != Status.None) revert SchemeExists(schemeId);
        _schemes[schemeId] = Scheme({
            name: name,
            paramsHash: paramsHash,
            specURI: specURI,
            verifier: verifier,
            status: Status.Active,
            addedAt: uint64(block.timestamp),
            changedAt: uint64(block.timestamp)
        });
        schemeIds.push(schemeId);
        emit SchemeAdded(schemeId, name, paramsHash, verifier, specURI);
    }

    /// @notice Retire a scheme (Deprecated) or stop it at once (Broken). A Broken scheme cannot be revived.
    function setStatus(bytes32 schemeId, Status status, bytes32 reasonHash) external onlyRole(SCHEME_ADMIN_ROLE) {
        Scheme storage s = _get(schemeId);
        if (status == Status.None || s.status == Status.Broken) revert InvalidScheme();
        s.status = status;
        s.changedAt = uint64(block.timestamp);
        emit SchemeStatusChanged(schemeId, status, reasonHash);
    }

    /// @notice Attach or replace the proof verifier, for example when the STARK verifier is ready.
    function setVerifier(bytes32 schemeId, address verifier) external onlyRole(SCHEME_ADMIN_ROLE) {
        Scheme storage s = _get(schemeId);
        s.verifier = verifier;
        s.changedAt = uint64(block.timestamp);
        emit VerifierChanged(schemeId, verifier);
    }

    function scheme(bytes32 schemeId) external view returns (Scheme memory) {
        return _get(schemeId);
    }

    function statusOf(bytes32 schemeId) external view returns (Status) {
        return _schemes[schemeId].status;
    }

    function isUsableForNewElections(bytes32 schemeId) external view returns (bool) {
        return _schemes[schemeId].status == Status.Active;
    }

    function schemeCount() external view returns (uint256) {
        return schemeIds.length;
    }

    function _get(bytes32 schemeId) internal view returns (Scheme storage s) {
        s = _schemes[schemeId];
        if (s.status == Status.None) revert UnknownScheme(schemeId);
    }
}
