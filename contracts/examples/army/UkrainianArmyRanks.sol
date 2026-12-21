// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IHierarchyTokenStructure} from "../../interfaces/IHierarchyTokenStructure.sol";
import {IMasterAccessNFT} from "../../interfaces/IMasterAccessNFT.sol";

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
