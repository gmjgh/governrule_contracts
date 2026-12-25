// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks the zero-knowledge proof that a trustee's partial decryption is correct: `d = c1 S + f` for the
/// agreed encrypted sum, with the key share whose public half was registered before voting, and flooding noise
/// below 2^floodBits (crates/pqballot-stark, partial.rs). A ballot verifier that also checks partials says so with
/// `supportsPartialProofs`; an election whose verifier does then accepts only proven partial decryptions.
interface IPartialVerifier {
    function supportsPartialProofs() external pure returns (bool);

    /// @param setMask the trustee set (bit i = trustee i) for k-of-m trustees, 0 when every trustee decrypts
    /// @param keyShare the public half of the key share (its hash was registered for the election)
    /// @param encryptedSum the agreed encrypted sum (its hash was agreed by the trustees)
    /// @param partialShare the partial decryption being published
    function verifyPartial(
        uint256 electionId,
        address trustee,
        uint32 setMask,
        bytes calldata keyShare,
        bytes calldata encryptedSum,
        bytes calldata partialShare,
        bytes calldata proof
    ) external view returns (bool);
}
