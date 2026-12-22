// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IBallotVerifier} from "./IBallotVerifier.sol";

/// @notice Verifies Universitas ballot proofs (crates/pqballot-stark) through the chain's ballot-proof precompile.
/// One verifier per parameter set; the parameters are the 48-byte block the Rust and TypeScript code share.
///
/// Precompile input: params (48) ++ election id (uint64, big-endian) ++ voter (20) ++ number of key chunks (1 byte)
/// ++ the chunk addresses (20 bytes each) ++ uint32 BE ciphertext length ++ ciphertext ++ proof. The precompile reads
/// the public key from the chunks' code itself, so the key (32 KiB per candidate) is never copied through the EVM.
/// Output: 32 bytes, 1 if the proof is valid.
contract StarkBallotVerifier is IBallotVerifier {
    /// Address of the precompile in the Universitas Besu fork.
    address public constant BALLOT_PROOF_PRECOMPILE = address(0xBA11);
    uint256 public constant MAX_KEY_CHUNKS = 96;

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
        address[] calldata publicKeyChunks,
        bytes calldata ciphertext,
        bytes calldata proof
    ) external view returns (bool) {
        uint256 chunks = publicKeyChunks.length;
        if (electionId > type(uint64).max || chunks == 0 || chunks > MAX_KEY_CHUNKS || ciphertext.length > type(uint32).max) {
            return false;
        }
        bytes memory addrs = new bytes(chunks * 20);
        for (uint256 i = 0; i < chunks; ++i) {
            bytes20 a = bytes20(publicKeyChunks[i]);
            assembly ("memory-safe") {
                mstore(add(add(addrs, 0x20), mul(i, 20)), a)
            }
        }
        bytes memory input = abi.encodePacked(
            params, uint64(electionId), voter, uint8(chunks), addrs, uint32(ciphertext.length), ciphertext, proof
        );
        (bool ok, bytes memory out) = precompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
