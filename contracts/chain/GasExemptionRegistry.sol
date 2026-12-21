// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// @title GasExemptionRegistry
/// @notice On-chain list of accounts that may send transactions on Universitas at gas price 0 (paying no uCredit).
/// Everyone else pays the network's minimum gas price in uCredit.
/// @dev The Universitas Besu fork reads this contract at a fixed address (set in the genesis file) through
/// `exemptionOf`, in three places: transaction pool admission, block building and block import validation.
/// Usage counting against the quotas happens inside the client; this contract only stores the policy.
/// The owner should be the governance executor (for example HierarchyVoting), so the list changes only by vote.
contract GasExemptionRegistry is Ownable {
    struct Exemption {
        bool exempt;
        uint64 gasPerBlock; // 0 = use the default
        uint64 gasPerEpoch; // 0 = use the default
        uint64 validUntil; // unix time, 0 = no expiry
    }

    struct Defaults {
        uint64 gasPerBlock;
        uint64 gasPerEpoch;
        uint64 epochBlocks;
    }

    /// @dev Storage layout is read by the Besu fork and must not change:
    /// slot 0 owner, slot 1 Defaults (packed), slot 2 _exemptions. A struct always starts a new slot,
    /// which keeps the defaults out of the owner's slot.
    Defaults public defaults;

    mapping(address account => Exemption) private _exemptions;
    address[] private _accounts;
    mapping(address account => uint256) private _indexPlusOne;

    event ExemptionSet(address indexed account, bool exempt, uint64 gasPerBlock, uint64 gasPerEpoch, uint64 validUntil);
    event DefaultsSet(uint64 gasPerBlock, uint64 gasPerEpoch, uint64 epochBlocks);

    error InvalidDefaults();

    constructor(address governance, uint64 gasPerBlock, uint64 gasPerEpoch, uint64 epochBlocks_) Ownable(governance) {
        _setDefaults(gasPerBlock, gasPerEpoch, epochBlocks_);
    }

    function setDefaults(uint64 gasPerBlock, uint64 gasPerEpoch, uint64 epochBlocks_) external onlyOwner {
        _setDefaults(gasPerBlock, gasPerEpoch, epochBlocks_);
    }

    function setExemption(address account, bool exempt, uint64 gasPerBlock, uint64 gasPerEpoch, uint64 validUntil)
        public
        onlyOwner
    {
        _exemptions[account] = Exemption(exempt, gasPerBlock, gasPerEpoch, validUntil);
        if (exempt && _indexPlusOne[account] == 0) {
            _accounts.push(account);
            _indexPlusOne[account] = _accounts.length;
        } else if (!exempt && _indexPlusOne[account] != 0) {
            uint256 index = _indexPlusOne[account] - 1;
            address last = _accounts[_accounts.length - 1];
            _accounts[index] = last;
            _indexPlusOne[last] = index + 1;
            _accounts.pop();
            delete _indexPlusOne[account];
        }
        emit ExemptionSet(account, exempt, gasPerBlock, gasPerEpoch, validUntil);
    }

    function setExemptions(address[] calldata accounts, bool exempt) external onlyOwner {
        for (uint256 i = 0; i < accounts.length; ++i) {
            setExemption(accounts[i], exempt, 0, 0, 0);
        }
    }

    /// @notice What the client checks for every zero-price transaction.
    function exemptionOf(address account)
        external
        view
        returns (bool exempt, uint64 gasPerBlock, uint64 gasPerEpoch, uint64 epochLength)
    {
        Exemption memory x = _exemptions[account];
        exempt = x.exempt && (x.validUntil == 0 || block.timestamp <= x.validUntil);
        Defaults memory d = defaults;
        gasPerBlock = x.gasPerBlock == 0 ? d.gasPerBlock : x.gasPerBlock;
        gasPerEpoch = x.gasPerEpoch == 0 ? d.gasPerEpoch : x.gasPerEpoch;
        epochLength = d.epochBlocks;
    }

    function isExempt(address account) external view returns (bool) {
        Exemption memory x = _exemptions[account];
        return x.exempt && (x.validUntil == 0 || block.timestamp <= x.validUntil);
    }

    function exemptAccounts(uint256 offset, uint256 limit) external view returns (address[] memory page) {
        uint256 end = offset + limit > _accounts.length ? _accounts.length : offset + limit;
        uint256 size = offset >= end ? 0 : end - offset;
        page = new address[](size);
        for (uint256 i = 0; i < size; ++i) {
            page[i] = _accounts[offset + i];
        }
    }

    function exemptCount() external view returns (uint256) {
        return _accounts.length;
    }

    function _setDefaults(uint64 gasPerBlock, uint64 gasPerEpoch, uint64 epochBlocks_) internal {
        if (gasPerBlock == 0 || gasPerEpoch < gasPerBlock || epochBlocks_ == 0) revert InvalidDefaults();
        defaults = Defaults(gasPerBlock, gasPerEpoch, epochBlocks_);
        emit DefaultsSet(gasPerBlock, gasPerEpoch, epochBlocks_);
    }
}
