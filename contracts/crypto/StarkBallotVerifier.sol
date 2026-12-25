// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IBallotVerifier} from "./IBallotVerifier.sol";
import {IPartialVerifier} from "./IPartialVerifier.sol";

/// @notice Verifies Universitas ballot proofs (crates/pqballot-stark) through the chain's ballot-proof precompile.
/// One verifier per parameter set; the parameters are the 48-byte block the Rust and TypeScript code share.
///
/// Precompile input: params (48) ++ election id (uint64, big-endian) ++ voter (20) ++ number of key chunks (1 byte)
/// ++ the chunk addresses (20 bytes each) ++ uint32 BE ciphertext length ++ ciphertext ++ proof. The precompile reads
/// the public key from the chunks' code itself, so the key (32 KiB per candidate) is never copied through the EVM.
/// Output: 32 bytes, 1 if the proof is valid.
///
/// Partial decryption proofs go to a second precompile. Input: params (48) ++ election id (uint64 BE) ++ trustee (20)
/// ++ set mask (uint32 BE) ++ for the key share, the sum and the partial each a uint32 BE length and the bytes ++ proof.
contract StarkBallotVerifier is IBallotVerifier, IPartialVerifier {
    /// Address of the precompile in the Universitas Besu fork.
    address public constant BALLOT_PROOF_PRECOMPILE = address(0xBA11);
    address public constant PARTIAL_PROOF_PRECOMPILE = address(0xBA12);
    uint256 public constant MAX_KEY_CHUNKS = 96;

    bytes public params;
    address public immutable precompile;
    address public immutable partialPrecompile;

    error BadParams();

    /// @param precompile_ the ballot-proof precompile (0 for the default); the partial-proof precompile is the next
    /// address (0xBA12 by default), so a test can deploy both mocks side by side
    constructor(bytes memory params_, address precompile_) {
        if (params_.length != 48) revert BadParams();
        params = params_;
        precompile = precompile_ == address(0) ? BALLOT_PROOF_PRECOMPILE : precompile_;
        partialPrecompile = precompile_ == address(0) ? PARTIAL_PROOF_PRECOMPILE : address(uint160(precompile_) + 1);
    }

    function supportsPartialProofs() external pure returns (bool) {
        return true;
    }

    function verifyPartial(
        uint256 electionId,
        address trustee,
        uint32 setMask,
        bytes calldata keyShare,
        bytes calldata encryptedSum,
        bytes calldata partialShare,
        bytes calldata proof
    ) external view returns (bool) {
        if (
            electionId > type(uint64).max || keyShare.length > type(uint32).max || encryptedSum.length > type(uint32).max
                || partialShare.length > type(uint32).max
        ) return false;
        bytes memory input = abi.encodePacked(
            params,
            uint64(electionId),
            trustee,
            setMask,
            uint32(keyShare.length),
            keyShare,
            uint32(encryptedSum.length),
            encryptedSum,
            uint32(partialShare.length),
            partialShare,
            proof
        );
        (bool ok, bytes memory out) = partialPrecompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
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
