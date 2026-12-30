// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks the proof of an anonymous weighted ballot (spec section 19): the ballot encrypts the points of one
/// of the election's weight classes on one candidate (or none) and on the turnout slot, its voter registered a leaf
/// in that class's tree, and the nullifier comes from the same secret. The proof hides the voter and the class.
interface IAnonymousBallotVerifier {
    /// @param statement the classes: one byte with their number, each class tree's root (32 bytes), then each
    /// class's points (uint32, big-endian)
    function verifyAnonymousBallot(
        uint256 electionId,
        bytes32 nullifier,
        address[] calldata publicKeyChunks,
        bytes calldata statement,
        bytes calldata ciphertext,
        bytes calldata proof
    ) external view returns (bool);
}
