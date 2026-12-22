// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IBallotVerifier} from "./IBallotVerifier.sol";

/// @notice Verifies Universitas ballot proofs (crates/pqballot-stark) through the chain's ballot-proof precompile.
/// One verifier per parameter set; the parameters are the 48-byte block the Rust and TypeScript code share.
///
/// Precompile input: params (48) ++ election id (uint64, big-endian) ++ voter (20) ++ uint32 BE public-key length
/// ++ public key ++ uint32 BE ciphertext length ++ ciphertext ++ proof. Output: 32 bytes, 1 if the proof is valid.
contract StarkBallotVerifier is IBallotVerifier {
    /// Address of the precompile in the Universitas Besu fork.
    address public constant BALLOT_PROOF_PRECOMPILE = address(0xBA11);

    bytes public params;
    address public immutable precompile;

    error BadParams();

    constructor(bytes memory params_, address precompile_) {
        if (params_.length != 48) revert BadParams();
        params = params_;
        precompile = precompile_ == address(0) ? BALLOT_PROOF_PRECOMPILE : precompile_;
    }

    function verifyBallot(
        uint256 electionId,
        address voter,
        bytes calldata publicKey,
        bytes calldata ciphertext,
        bytes calldata proof
    ) external view returns (bool) {
        if (electionId > type(uint64).max || publicKey.length > type(uint32).max || ciphertext.length > type(uint32).max) {
            return false;
        }
        bytes memory input = abi.encodePacked(
            params,
            uint64(electionId),
            voter,
            uint32(publicKey.length),
            publicKey,
            uint32(ciphertext.length),
            ciphertext,
            proof
        );
        (bool ok, bytes memory out) = precompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
