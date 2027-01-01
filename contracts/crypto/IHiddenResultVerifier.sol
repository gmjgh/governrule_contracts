// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks the two proofs of a hidden-result election (spec section 20): each trustee's committed partial
/// decryption, and the outcome proved from every opening without revealing the totals.
interface IHiddenResultVerifier {
    /// @notice True if this verifier checks hidden results; an election with a hidden result needs it.
    function supportsHiddenResults() external view returns (bool);

    /// @param keyId the trustee's index when every trustee decrypts, or the set mask for k-of-m trustees
    /// @param commitments one 32-byte Poseidon2 commitment per chunk of two slots
    function verifyHiddenPartial(
        uint256 electionId,
        address trustee,
        uint32 keyId,
        bytes calldata keyShare,
        bytes calldata encryptedSum,
        bytes calldata commitments,
        bytes calldata proof
    ) external view returns (bool);

    /// @param statement the outcome (3 bytes), the cast points (uint64), precision (uint32), turnout basis points
    /// (uint16), the number of partial decryptions (uint8), then for each its key id (uint32) and its commitments,
    /// all big-endian, in the order they were published
    function verifyOutcome(uint256 electionId, bytes calldata encryptedSum, bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool);
}
