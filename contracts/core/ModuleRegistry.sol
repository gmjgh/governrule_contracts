// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "./GovernedUpgradeable.sol";

/// @title ModuleRegistry
/// @notice The organisation's table of contents: which contract does what (structure, voting, elections, records,
/// mandates, budgets, or any module added later). APIs, MCP servers and UIs discover the system from here, and
/// governance swaps or adds modules without redeploying the rest.
contract ModuleRegistry is GovernedUpgradeable {
    bytes32 public constant REGISTRAR_ROLE = keccak256("MODULE_REGISTRAR_ROLE");

    struct Module {
        address implementation; // the module's address (usually a proxy)
        uint32 version;
        bool active;
        string kind; // e.g. "structure", "voting", "records"
        string metadataURI; // ABI, docs, MCP tool descriptions
    }

    mapping(bytes32 moduleId => Module) private _modules;
    bytes32[] private _ids;

    event ModuleSet(bytes32 indexed moduleId, address indexed implementation, uint32 version, string kind, string metadataURI);
    event ModuleStatusChanged(bytes32 indexed moduleId, bool active);

    error UnknownModule(bytes32 moduleId);
    error ZeroAddress();

    function initialize(address admin) external initializer {
        __Governed_init(admin);
        _grantRole(REGISTRAR_ROLE, admin);
    }

    /// @notice Adds a module or points an existing id at a new address (version goes up by one).
    function setModule(bytes32 moduleId, address implementation, string calldata kind, string calldata metadataURI)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        if (implementation == address(0)) revert ZeroAddress();
        Module storage m = _modules[moduleId];
        if (m.version == 0) _ids.push(moduleId);
        m.implementation = implementation;
        m.version += 1;
        m.active = true;
        m.kind = kind;
        m.metadataURI = metadataURI;
        emit ModuleSet(moduleId, implementation, m.version, kind, metadataURI);
    }

    function setModuleActive(bytes32 moduleId, bool active) external onlyRole(REGISTRAR_ROLE) {
        Module storage m = _modules[moduleId];
        if (m.version == 0) revert UnknownModule(moduleId);
        m.active = active;
        emit ModuleStatusChanged(moduleId, active);
    }

    function moduleAddress(bytes32 moduleId) external view returns (address) {
        Module storage m = _modules[moduleId];
        if (!m.active) revert UnknownModule(moduleId);
        return m.implementation;
    }

    function getModule(bytes32 moduleId) external view returns (Module memory) {
        return _modules[moduleId];
    }

    function moduleIds() external view returns (bytes32[] memory) {
        return _ids;
    }
}
