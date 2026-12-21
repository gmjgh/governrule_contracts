// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Draft interface for the weighted encrypted ballot (docs/encrypted-ballot-spec.md). Not implemented yet.
interface IEncryptedElection {
    event LeafRegistered(uint256 indexed electionId, bytes32 leaf);
    event BallotCast(uint256 indexed electionId, bytes32 indexed nullifier);
    event PartialDecryptionPublished(uint256 indexed electionId, address indexed trustee);
    event Finalized(uint256 indexed electionId, uint256[] totals, uint256 turnout);

    /// Registrar only, before the snapshot. leaf = H(voterSecret, group).
    function registerLeaf(uint256 electionId, bytes32 leaf) external;

    /// Anyone (usually the relayer). The proof shows a valid weighted ballot from an unspent registered leaf.
    function castBallot(uint256 electionId, bytes calldata ciphertext, bytes32 nullifier, bytes calldata proof) external;

    /// Trustees only, after voting closes.
    function publishPartialDecryption(uint256 electionId, bytes calldata share, bytes calldata proof) external;

    /// Anyone; checked against the published partial decryptions.
    function finalize(uint256 electionId, uint256[] calldata totals, uint256 turnout) external;

    function encryptedSum(uint256 electionId) external view returns (bytes memory);
    function isNullifierUsed(uint256 electionId, bytes32 nullifier) external view returns (bool);
}
