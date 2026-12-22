// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "./GovernedUpgradeable.sol";

/// @title HistoryIndex
/// @notice On-chain index of organisational history, so applications can page through "everything about this
/// person", "everything in this unit" or "all records of this kind" with plain view calls instead of scanning logs
/// or keeping a separate database. The index is chain state: every validator agrees on it, and anyone can check it.
/// @dev Modules with WRITER_ROLE append entries. An entry is filed under several keys at once; use the key helpers
/// so writers and readers agree: accountKey(address), unitKey(bytes32), kindKey(bytes32), moduleKey(address).
contract HistoryIndex is GovernedUpgradeable {
    bytes32 public constant WRITER_ROLE = keccak256("HISTORY_WRITER_ROLE");

    struct Entry {
        // module, blockNumber and timestamp share one storage slot, so an entry costs 4 slots
        address module; // contract that wrote it
        uint64 blockNumber;
        uint32 timestamp;
        bytes32 kind; // e.g. keccak256("record.issued"), keccak256("vote.cast")
        bytes32 ref; // id inside that module (record id, proposal id...), as bytes32
        bytes32 extra; // optional detail (unit, office, choice hash...)
    }

    Entry[] private _entries;
    mapping(bytes32 key => uint256[]) private _byKey;
    /// @notice Kinds filed only under the keys their writer gives, not also under their kind and module. Meant for
    /// high-volume events such as individual votes, where each extra list costs storage on every write.
    mapping(bytes32 kind => bool) public lean;

    event LeanKindSet(bytes32 indexed kind, bool lean);
    event Indexed(uint256 indexed entryId, address indexed module, bytes32 indexed kind, bytes32 ref, bytes32[] keys);

    function initialize(address admin) external initializer {
        __Governed_init(admin);
    }

    // ------------------------------------------------------------------ keys

    function accountKey(address account) public pure returns (bytes32) {
        return keccak256(abi.encode("account", account));
    }

    function unitKey(bytes32 unitId) public pure returns (bytes32) {
        return keccak256(abi.encode("unit", unitId));
    }

    function kindKey(bytes32 kind) public pure returns (bytes32) {
        return keccak256(abi.encode("kind", kind));
    }

    function moduleKey(address module) public pure returns (bytes32) {
        return keccak256(abi.encode("module", module));
    }

    // ------------------------------------------------------------------ write

    /// @notice Appends one entry and files it under the given keys plus its kind and its module.
    function append(bytes32 kind, bytes32 ref, bytes32 extra, bytes32[] calldata keys)
        external
        onlyRole(WRITER_ROLE)
        returns (uint256 entryId)
    {
        entryId = _entries.length;
        _entries.push(Entry(msg.sender, uint64(block.number), uint32(block.timestamp), kind, ref, extra));
        for (uint256 i = 0; i < keys.length; ++i) {
            _byKey[keys[i]].push(entryId);
        }
        if (!lean[kind]) {
            _byKey[kindKey(kind)].push(entryId);
            _byKey[moduleKey(msg.sender)].push(entryId);
        }
        emit Indexed(entryId, msg.sender, kind, ref, keys);
    }

    function setLean(bytes32 kind, bool isLean) external onlyRole(DEFAULT_ADMIN_ROLE) {
        lean[kind] = isLean;
        emit LeanKindSet(kind, isLean);
    }

    // ------------------------------------------------------------------ read

    function entryCount() external view returns (uint256) {
        return _entries.length;
    }

    function entry(uint256 entryId) external view returns (Entry memory) {
        return _entries[entryId];
    }

    function count(bytes32 key) external view returns (uint256) {
        return _byKey[key].length;
    }

    /// @notice A page of entries under a key. With newestFirst, offset 0 is the latest entry.
    function page(bytes32 key, uint256 offset, uint256 limit, bool newestFirst)
        external
        view
        returns (uint256[] memory ids, Entry[] memory entries)
    {
        uint256[] storage all = _byKey[key];
        uint256 n = all.length;
        uint256 size = offset >= n ? 0 : (n - offset < limit ? n - offset : limit);
        ids = new uint256[](size);
        entries = new Entry[](size);
        for (uint256 i = 0; i < size; ++i) {
            uint256 id = newestFirst ? all[n - 1 - offset - i] : all[offset + i];
            ids[i] = id;
            entries[i] = _entries[id];
        }
    }

    /// @notice Entries under a key within a block range, newest first, scanning at most `maxScan` index slots.
    function pageInBlocks(bytes32 key, uint64 fromBlock, uint64 toBlock, uint256 maxScan)
        external
        view
        returns (uint256[] memory ids)
    {
        uint256[] storage all = _byKey[key];
        uint256[] memory tmp = new uint256[](maxScan);
        uint256 found;
        uint256 scanned;
        for (uint256 i = all.length; i > 0 && scanned < maxScan; --i) {
            Entry storage e = _entries[all[i - 1]];
            ++scanned;
            if (e.blockNumber > toBlock) continue;
            if (e.blockNumber < fromBlock) break;
            tmp[found++] = all[i - 1];
        }
        ids = new uint256[](found);
        for (uint256 i = 0; i < found; ++i) {
            ids[i] = tmp[i];
        }
    }
}
