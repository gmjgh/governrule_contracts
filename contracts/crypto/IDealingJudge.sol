// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Judges a complaint about a dealer (spec section 17; crates/pqballot-stark, complaint.rs): from the
/// complainer's revealed channel seed it rebuilds the complainer's ML-KEM-768 keys, checks them against the
/// registered encapsulation key, opens the sealed bundle the dealer posted, and checks every key share in it against
/// its set's registered public share. A ballot verifier that can do this says so with `supportsDealingJudge`.
interface IDealingJudge {
    function supportsDealingJudge() external pure returns (bool);

    /// @param input the precompile's input after the parameter block: chain id (uint64) ++ contract (20) ++ election
    /// id (32) ++ m, k, dealer, recipient (1 byte each) ++ seed (64) ++ encapsulation key (1184) ++ sealed bundle
    /// (uint32 length and bytes) ++ number of sets (1 byte) ++ per set: mask (uint32), public share (uint32 length and
    /// bytes), all big-endian
    /// @return verdict 1 when the dealer is at fault, 2 when the complainer is, 0 when the complaint cannot be judged
    function judgeDealing(bytes calldata input) external view returns (uint8 verdict);
}
