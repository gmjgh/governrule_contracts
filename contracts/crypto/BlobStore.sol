// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Stores large immutable byte strings as contract code (the SSTORE2 pattern): writing costs about
/// 200 gas per byte once, reading is an EXTCODECOPY. Used for election public keys, which a ballot-proof verifier
/// must read on every ballot but which are far too large for storage slots.
library BlobStore {
    /// EIP-170 limit minus the leading STOP byte.
    uint256 internal constant MAX_CHUNK = 24575;

    error ChunkTooLarge();
    error WriteFailed();

    function write(bytes memory data) internal returns (address pointer) {
        if (data.length > MAX_CHUNK) revert ChunkTooLarge();
        // init code: copy the runtime (0x00 ++ data) to memory and return it
        bytes memory runtime = abi.encodePacked(hex"00", data);
        bytes memory init = abi.encodePacked(hex"61", uint16(runtime.length), hex"80600c6000396000f3", runtime);
        assembly ("memory-safe") {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        if (pointer == address(0)) revert WriteFailed();
    }

    function read(address pointer) internal view returns (bytes memory data) {
        uint256 size = pointer.code.length;
        if (size == 0) return data;
        data = new bytes(size - 1);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(data, 0x20), 1, sub(size, 1))
        }
    }
}
