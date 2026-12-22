// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {HistoryIndex} from "./HistoryIndex.sol";

/// @notice Mixin for modules that file their events in the HistoryIndex. Uses ERC-7201 namespaced storage, so it can
/// be added to upgradeable modules without shifting their existing storage.
abstract contract HistoryWriter {
    /// @custom:storage-location erc7201:universitas.storage.HistoryWriter
    struct HistoryWriterStorage {
        HistoryIndex history;
    }

    // keccak256(abi.encode(uint256(keccak256("universitas.storage.HistoryWriter")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant HISTORY_WRITER_STORAGE =
        0x0bd5c4860f1ce771dbc1df953c899bab59dad45ac3dda1297d4708e137806900;

    event HistoryIndexSet(address history);

    function _historyStorage() private pure returns (HistoryWriterStorage storage s) {
        bytes32 slot = HISTORY_WRITER_STORAGE;
        assembly {
            s.slot := slot
        }
    }

    function historyIndex() public view returns (HistoryIndex) {
        return _historyStorage().history;
    }

    function _setHistoryIndex(address history) internal {
        _historyStorage().history = HistoryIndex(history);
        emit HistoryIndexSet(history);
    }

    /// @dev No-op until an index is set, so modules work without one.
    function _logHistory(bytes32 kind, bytes32 ref, bytes32 extra, bytes32[] memory keys) internal {
        HistoryIndex h = _historyStorage().history;
        if (address(h) != address(0)) h.append(kind, ref, extra, keys);
    }

    function _keys1(bytes32 a) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](1);
        k[0] = a;
    }

    function _keys2(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](2);
        k[0] = a;
        k[1] = b;
    }

    function _accountKey(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode("account", account));
    }

    function _unitKey(bytes32 unitId) internal pure returns (bytes32) {
        return keccak256(abi.encode("unit", unitId));
    }
}
