// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC721Votes} from "@openzeppelin/contracts/token/ERC721/extensions/ERC721Votes.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IMasterAccessNFT} from "./interfaces/IMasterAccessNFT.sol";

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
        // take it out of the list too: a scope removed and added again would otherwise be listed twice, and every
        // transfer or burn would then move its access balance twice
        address[] storage scopes = _tokenScopes[tokenId];
        for (uint256 i = 0; i < scopes.length; ++i) {
            if (scopes[i] == structure) {
                scopes[i] = scopes[scopes.length - 1];
                scopes.pop();
                break;
            }
        }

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
