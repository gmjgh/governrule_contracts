// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks the zero-knowledge proof that an encrypted ballot is valid (one candidate, small noise, bound to
/// this election and voter). Each ballot scheme in CryptoSchemeRegistry names its verifier, so a new proof system
/// arrives together with a new scheme; an election keeps the verifier its scheme had when it was created.
/// On Universitas the verifier calls the ballot-proof precompile.
interface IBallotVerifier {
    /// @param publicKeyChunks the BlobStore contracts that hold the election's joint public key, in order (its hash
    /// was checked against the one fixed at creation when it was sealed); the verifier reads the key from them
    /// @param ciphertext the ciphertext inside the ballot envelope
    function verifyBallot(
        uint256 electionId,
        address voter,
        address[] calldata publicKeyChunks,
        bytes calldata ciphertext,
        bytes calldata proof
    ) external view returns (bool);
}
