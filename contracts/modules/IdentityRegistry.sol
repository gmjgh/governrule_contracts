// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";

/// @title IdentityRegistry
/// @notice Binds blockchain accounts to verified identities without putting personal data on chain. A verifier
/// (the API after a university SSO, Diia, email or university-key sign-in, plus a wallet signature) records only a
/// commitment: keccak256(salt, provider, subject). The salt stays off chain with the person, so the commitment
/// reveals nothing, but the person can later prove which identity an account belongs to.
/// @dev Other modules can require `isVerified` before enrolment or voting. One identity can hold one active account
/// per provider; binding a new account (lost key) revokes the old one and leaves both on record.
contract IdentityRegistry is GovernedUpgradeable, HistoryWriter {
    bytes32 public constant VERIFIER_ROLE = keccak256("IDENTITY_VERIFIER_ROLE");

    struct Provider {
        bool enabled;
        uint64 validitySeconds; // 0 = no expiry
        string name; // "university-sso", "diia", "email", "university-key"
    }

    struct Binding {
        bytes32 provider;
        bytes32 identityCommitment;
        uint64 verifiedAt;
        uint64 expiresAt; // 0 = no expiry
        bool revoked;
    }

    mapping(bytes32 providerId => Provider) public providers;
    mapping(address account => mapping(bytes32 providerId => Binding)) private _bindings;
    mapping(bytes32 identityCommitment => address) public accountOfIdentity;
    mapping(address account => bytes32[]) private _providersOf;

    event ProviderSet(bytes32 indexed providerId, string name, bool enabled, uint64 validitySeconds);
    event IdentityBound(
        address indexed account, bytes32 indexed providerId, bytes32 indexed identityCommitment, uint64 expiresAt
    );
    event IdentityRevoked(address indexed account, bytes32 indexed providerId, bytes32 reasonHash);

    error ProviderDisabled(bytes32 providerId);
    error NotBound(address account, bytes32 providerId);

    function initialize(address admin) external initializer {
        __Governed_init(admin);
    }

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    function setProvider(bytes32 providerId, string calldata name, bool enabled, uint64 validitySeconds)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        providers[providerId] = Provider(enabled, validitySeconds, name);
        emit ProviderSet(providerId, name, enabled, validitySeconds);
    }

    function bind(address account, bytes32 providerId, bytes32 identityCommitment) external onlyRole(VERIFIER_ROLE) {
        Provider memory p = providers[providerId];
        if (!p.enabled) revert ProviderDisabled(providerId);

        address previous = accountOfIdentity[identityCommitment];
        if (previous != address(0) && previous != account) {
            Binding storage old = _bindings[previous][providerId];
            // revoke the previous account's binding only if it is still this identity: it may have been bound to
            // another identity since, which must stay valid
            if (!old.revoked && old.identityCommitment == identityCommitment) {
                old.revoked = true;
                emit IdentityRevoked(previous, providerId, keccak256("rebound"));
            }
        }

        Binding storage b = _bindings[account][providerId];
        if (b.verifiedAt == 0) _providersOf[account].push(providerId);
        // this account's earlier identity for the provider no longer points here
        if (b.identityCommitment != bytes32(0) && b.identityCommitment != identityCommitment
                && accountOfIdentity[b.identityCommitment] == account) {
            delete accountOfIdentity[b.identityCommitment];
        }
        uint64 expiresAt = p.validitySeconds == 0 ? 0 : uint64(block.timestamp) + p.validitySeconds;
        _bindings[account][providerId] =
            Binding(providerId, identityCommitment, uint64(block.timestamp), expiresAt, false);
        accountOfIdentity[identityCommitment] = account;
        emit IdentityBound(account, providerId, identityCommitment, expiresAt);
        _logHistory(keccak256("identity.bound"), providerId, bytes32(0), _keys1(_accountKey(account)));
    }

    function revoke(address account, bytes32 providerId, bytes32 reasonHash) external onlyRole(VERIFIER_ROLE) {
        Binding storage b = _bindings[account][providerId];
        if (b.verifiedAt == 0) revert NotBound(account, providerId);
        b.revoked = true;
        emit IdentityRevoked(account, providerId, reasonHash);
        _logHistory(keccak256("identity.revoked"), providerId, reasonHash, _keys1(_accountKey(account)));
    }

    function isVerified(address account, bytes32 providerId) public view returns (bool) {
        Binding storage b = _bindings[account][providerId];
        return b.verifiedAt != 0 && !b.revoked && (b.expiresAt == 0 || block.timestamp <= b.expiresAt)
            && providers[providerId].enabled;
    }

    /// @notice True if the account is verified by at least one enabled provider.
    function isVerifiedByAny(address account) external view returns (bool) {
        bytes32[] storage list = _providersOf[account];
        for (uint256 i = 0; i < list.length; ++i) {
            if (isVerified(account, list[i])) return true;
        }
        return false;
    }

    function bindingOf(address account, bytes32 providerId) external view returns (Binding memory) {
        return _bindings[account][providerId];
    }

    function providersOf(address account) external view returns (bytes32[] memory) {
        return _providersOf[account];
    }

    /// @notice Commitment the verifier stores; computed off chain the same way.
    function commitmentOf(bytes32 salt, bytes32 providerId, string calldata subject) external pure returns (bytes32) {
        return keccak256(abi.encode(salt, providerId, subject));
    }
}
