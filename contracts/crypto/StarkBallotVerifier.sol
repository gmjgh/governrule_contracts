// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IBallotVerifier} from "./IBallotVerifier.sol";
import {IPartialVerifier} from "./IPartialVerifier.sol";
import {IDealingJudge} from "./IDealingJudge.sol";
import {IAnonymousBallotVerifier} from "./IAnonymousBallotVerifier.sol";
import {IHiddenResultVerifier} from "./IHiddenResultVerifier.sol";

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
///
/// Complaints about dealers go to a third precompile (0xBA13): params (48) ++ the complaint (IDealingJudge). Output:
/// 32 bytes, 1 when the dealer is at fault, 2 when the complainer is, 0 when the complaint cannot be judged.
///
/// Anonymous ballots go to a fourth precompile (0xBA14): params (48) ++ election id (uint64 BE) ++ nullifier (32) ++
/// number of key chunks (1 byte) ++ the chunk addresses ++ uint16 BE statement length ++ statement ++ uint32 BE
/// ciphertext length ++ ciphertext ++ proof. Output: 32 bytes, 1 if the proof is valid.
///
/// Hidden results (spec section 20) use two more: committed partial decryptions (0xBA16): params (48) ++ election id
/// (uint64 BE) ++ trustee (20) ++ key id (uint32 BE) ++ for the key share, the sum and the commitments each a uint32
/// BE length and the bytes ++ proof; and outcomes (0xBA17): params (48) ++ election id (uint64 BE) ++ for the sum and
/// the statement each a uint32 BE length and the bytes ++ proof. Both output 32 bytes, 1 if the proof is valid.
contract StarkBallotVerifier is IBallotVerifier, IPartialVerifier, IDealingJudge, IAnonymousBallotVerifier, IHiddenResultVerifier {
    /// Address of the precompile in the Universitas Besu fork.
    address public constant BALLOT_PROOF_PRECOMPILE = address(0xBA11);
    address public constant PARTIAL_PROOF_PRECOMPILE = address(0xBA12);
    address public constant DEALING_JUDGE_PRECOMPILE = address(0xBA13);
    address public constant ANONYMOUS_BALLOT_PRECOMPILE = address(0xBA14);
    address public constant HIDDEN_PARTIAL_PRECOMPILE = address(0xBA16);
    address public constant OUTCOME_PRECOMPILE = address(0xBA17);
    uint256 public constant MAX_KEY_CHUNKS = 96;

    bytes public params;
    address public immutable precompile;
    address public immutable partialPrecompile;
    address public immutable dealingPrecompile;
    address public immutable anonymousPrecompile;
    address public immutable hiddenPartialPrecompile;
    address public immutable outcomePrecompile;

    error BadParams();

    /// @param precompile_ the ballot-proof precompile (0 for the default); the partial-proof and dealing-judge
    /// precompiles are the next two addresses (0xBA12 and 0xBA13 by default), so a test can deploy mocks side by side
    constructor(bytes memory params_, address precompile_) {
        if (params_.length != 48) revert BadParams();
        params = params_;
        precompile = precompile_ == address(0) ? BALLOT_PROOF_PRECOMPILE : precompile_;
        partialPrecompile = precompile_ == address(0) ? PARTIAL_PROOF_PRECOMPILE : address(uint160(precompile_) + 1);
        dealingPrecompile = precompile_ == address(0) ? DEALING_JUDGE_PRECOMPILE : address(uint160(precompile_) + 2);
        anonymousPrecompile = precompile_ == address(0) ? ANONYMOUS_BALLOT_PRECOMPILE : address(uint160(precompile_) + 3);
        // +4 is the Poseidon2 precompile (0xBA15), which AnonymousBallots calls directly
        hiddenPartialPrecompile = precompile_ == address(0) ? HIDDEN_PARTIAL_PRECOMPILE : address(uint160(precompile_) + 5);
        outcomePrecompile = precompile_ == address(0) ? OUTCOME_PRECOMPILE : address(uint160(precompile_) + 6);
    }

    function supportsDealingJudge() external pure returns (bool) {
        return true;
    }

    function judgeDealing(bytes calldata input) external view returns (uint8) {
        (bool ok, bytes memory out) = dealingPrecompile.staticcall(bytes.concat(params, input));
        if (!ok || out.length != 32) return 0;
        uint256 v = abi.decode(out, (uint256));
        return v == 1 || v == 2 ? uint8(v) : 0;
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

    function verifyAnonymousBallot(
        uint256 electionId,
        bytes32 nullifier,
        address[] calldata publicKeyChunks,
        bytes calldata statement,
        bytes calldata ciphertext,
        bytes calldata proof
    ) external view returns (bool) {
        uint256 chunks = publicKeyChunks.length;
        if (
            electionId > type(uint64).max || chunks == 0 || chunks > MAX_KEY_CHUNKS || statement.length > type(uint16).max
                || ciphertext.length > type(uint32).max
        ) return false;
        bytes memory input = abi.encodePacked(
            params,
            uint64(electionId),
            nullifier,
            uint8(chunks),
            _addresses(publicKeyChunks),
            uint16(statement.length),
            statement,
            uint32(ciphertext.length),
            ciphertext,
            proof
        );
        (bool ok, bytes memory out) = anonymousPrecompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function supportsHiddenResults() external pure returns (bool) {
        return true;
    }

    function verifyHiddenPartial(
        uint256 electionId,
        address trustee,
        uint32 keyId,
        bytes calldata keyShare,
        bytes calldata encryptedSum,
        bytes calldata commitments,
        bytes calldata proof
    ) external view returns (bool) {
        if (
            electionId > type(uint64).max || keyShare.length > type(uint32).max || encryptedSum.length > type(uint32).max
                || commitments.length > type(uint32).max
        ) return false;
        bytes memory input = abi.encodePacked(
            params,
            uint64(electionId),
            trustee,
            keyId,
            uint32(keyShare.length),
            keyShare,
            uint32(encryptedSum.length),
            encryptedSum,
            uint32(commitments.length),
            commitments,
            proof
        );
        (bool ok, bytes memory out) = hiddenPartialPrecompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function verifyOutcome(uint256 electionId, bytes calldata encryptedSum, bytes calldata statement, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (electionId > type(uint64).max || encryptedSum.length > type(uint32).max || statement.length > type(uint32).max) {
            return false;
        }
        bytes memory input = abi.encodePacked(
            params, uint64(electionId), uint32(encryptedSum.length), encryptedSum, uint32(statement.length), statement, proof
        );
        (bool ok, bytes memory out) = outcomePrecompile.staticcall(input);
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function _addresses(address[] calldata a) private pure returns (bytes memory addrs) {
        addrs = new bytes(a.length * 20);
        for (uint256 i = 0; i < a.length; ++i) {
            bytes20 x = bytes20(a[i]);
            assembly ("memory-safe") {
                mstore(add(add(addrs, 0x20), mul(i, 20)), x)
            }
        }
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
