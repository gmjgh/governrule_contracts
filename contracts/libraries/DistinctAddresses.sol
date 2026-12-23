// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Checks that a short list holds no address twice (a candidate listed twice would split its own votes).
library DistinctAddresses {
    /// Lists longer than this are refused: the check is quadratic.
    uint256 internal constant MAX_LENGTH = 64;

    function check(address[] calldata list) internal pure returns (bool) {
        uint256 n = list.length;
        if (n > MAX_LENGTH) return false;
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = 0; j < i; ++j) {
                if (list[i] == list[j]) return false;
            }
        }
        return true;
    }
}
