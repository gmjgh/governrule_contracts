// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks the zero-knowledge proof that an encrypted ballot is valid (one candidate, the voter's own weight,
/// not cast twice). Each ballot scheme in CryptoSchemeRegistry names its verifier, so a new proof system arrives
/// together with a new scheme. On Universitas the verifier can call a STARK-verification precompile.
interface IBallotVerifier {
    function verifyBallot(uint256 electionId, address voter, bytes32 ballotHash, bytes calldata proof)
        external
        view
        returns (bool);
}
