// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {GovernedUpgradeable} from "../core/GovernedUpgradeable.sol";
import {HistoryWriter} from "../core/HistoryWriter.sol";
import {IdentityRegistry} from "./IdentityRegistry.sol";
import {ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ContextUpgradeable.sol";
import {ERC2771ContextUpgradeable} from "@openzeppelin/contracts-upgradeable/metatx/ERC2771ContextUpgradeable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title UCreditTreasury
/// @notice Holds the network's native uCredit and hands it out in two ways, so people can build and run applications
/// on Universitas:
///  - Grants: governance (GRANTER_ROLE, normally the voting engine) sends an amount to a project or person.
///  - Allowance: every verified person can claim a fixed amount once per period. Claims are counted per identity
///    commitment, not per account, so one person cannot claim twice by linking another wallet, and the period
///    budget caps the total.
/// @dev The genesis file funds this contract. Claims can be relayed through the ERC-2771 forwarder, so a newcomer
/// with zero uCredit can still claim.
contract UCreditTreasury is GovernedUpgradeable, ERC2771ContextUpgradeable, HistoryWriter, ReentrancyGuard {
    bytes32 public constant GRANTER_ROLE = keccak256("TREASURY_GRANTER_ROLE");

    struct AllowanceConfig {
        bool enabled;
        uint128 amountPerPeriod;
        uint128 budgetPerPeriod;
        uint64 periodSeconds;
        uint64 startsAt;
    }

    IdentityRegistry public identity;
    AllowanceConfig public allowance;
    mapping(bytes32 providerId => bool) public allowanceProviders;
    /// When each identity last claimed (a timestamp, so that a changed schedule cannot make it look unclaimed).
    mapping(bytes32 identityCommitment => uint256) public lastClaimAt;
    /// What has been claimed in the period that starts at this timestamp.
    mapping(uint256 periodStart => uint256) public claimedInPeriod;
    uint256 public totalGranted;
    uint256 public totalClaimed;
    // appended after the original variables, so the storage layout of an upgraded proxy is unchanged
    /// The same, per account: commitments are salted per provider, so one wallet verified by both university SSO
    /// and Diia would otherwise claim twice. A person who binds different wallets to different providers is still
    /// counted once per wallet; linking them would need a cross-provider identifier, which the registry avoids.
    mapping(address account => uint256) public lastAccountClaimAt;

    event Funded(address indexed from, uint256 amount);
    event Granted(address indexed to, uint256 amount, bytes32 reasonHash);
    event AllowanceConfigured(AllowanceConfig config);
    event AllowanceProviderSet(bytes32 indexed providerId, bool allowed);
    event AllowanceClaimed(address indexed account, bytes32 indexed identityCommitment, uint256 period, uint256 amount);

    error AllowanceDisabled();
    error ProviderNotAllowed(bytes32 providerId);
    error NotVerified();
    error AlreadyClaimed(uint256 period);
    error BudgetExhausted(uint256 period);
    error InsufficientFunds();
    error TransferFailed();
    error InvalidConfig();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address trustedForwarder) ERC2771ContextUpgradeable(trustedForwarder) {}

    function initialize(address admin, IdentityRegistry identity_) external initializer {
        __Governed_init(admin);
        _grantRole(GRANTER_ROLE, admin);
        identity = identity_;
    }

    receive() external payable {
        emit Funded(msg.sender, msg.value);
    }

    function setHistoryIndex(address index) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setHistoryIndex(index);
    }

    // ------------------------------------------------------------------ grants

    function grant(address payable to, uint256 amount, bytes32 reasonHash)
        external
        onlyRole(GRANTER_ROLE)
        nonReentrant
    {
        if (address(this).balance < amount) revert InsufficientFunds();
        totalGranted += amount;
        _pay(to, amount);
        emit Granted(to, amount, reasonHash);
        _logHistory(keccak256("treasury.granted"), bytes32(amount), reasonHash, _keys1(_accountKey(to)));
    }

    // ------------------------------------------------------------------ allowance

    function configureAllowance(AllowanceConfig calldata config) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (
            config.enabled
                && (config.periodSeconds == 0
                    || config.amountPerPeriod == 0
                    || config.budgetPerPeriod < config.amountPerPeriod)
        ) {
            revert InvalidConfig();
        }
        allowance = config;
        emit AllowanceConfigured(config);
    }

    /// @notice Which identity providers count for the allowance (for example university SSO and Diia, not email).
    function setAllowanceProvider(bytes32 providerId, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        allowanceProviders[providerId] = allowed;
        emit AllowanceProviderSet(providerId, allowed);
    }

    function currentPeriod() public view returns (uint256) {
        AllowanceConfig memory c = allowance;
        if (c.periodSeconds == 0 || block.timestamp < c.startsAt) return 0;
        return (block.timestamp - c.startsAt) / c.periodSeconds;
    }

    /// @notice When the current period began. Claims are compared with this time, not with a period number: period
    /// numbers restart when governance changes the schedule, which would allow a repeat claim or block a fair one.
    function currentPeriodStart() public view returns (uint256) {
        AllowanceConfig memory c = allowance;
        if (c.periodSeconds == 0 || block.timestamp < c.startsAt) return c.startsAt;
        return c.startsAt + currentPeriod() * c.periodSeconds;
    }

    function _claimedThisPeriod(uint256 last, uint256 periodStart) internal pure returns (bool) {
        return last != 0 && last >= periodStart;
    }

    function claimAllowance(bytes32 providerId) external nonReentrant returns (uint256 amount) {
        AllowanceConfig memory c = allowance;
        if (!c.enabled || block.timestamp < c.startsAt) revert AllowanceDisabled();
        if (!allowanceProviders[providerId]) revert ProviderNotAllowed(providerId);
        address account = _msgSender();
        if (!identity.isVerified(account, providerId)) revert NotVerified();
        bytes32 commitment = identity.bindingOf(account, providerId).identityCommitment;

        uint256 period = currentPeriod();
        uint256 periodStart = currentPeriodStart();
        if (_claimedThisPeriod(lastClaimAt[commitment], periodStart)) revert AlreadyClaimed(period);
        if (_claimedThisPeriod(lastAccountClaimAt[account], periodStart)) revert AlreadyClaimed(period);
        if (claimedInPeriod[periodStart] + c.amountPerPeriod > c.budgetPerPeriod) revert BudgetExhausted(period);
        if (address(this).balance < c.amountPerPeriod) revert InsufficientFunds();

        lastClaimAt[commitment] = block.timestamp;
        lastAccountClaimAt[account] = block.timestamp;
        claimedInPeriod[periodStart] += c.amountPerPeriod;
        totalClaimed += c.amountPerPeriod;
        amount = c.amountPerPeriod;
        _pay(payable(account), amount);
        emit AllowanceClaimed(account, commitment, period, amount);
        _logHistory(keccak256("treasury.allowance"), bytes32(period), bytes32(amount), _keys1(_accountKey(account)));
    }

    function canClaim(address account, bytes32 providerId) external view returns (bool) {
        AllowanceConfig memory c = allowance;
        if (!c.enabled || block.timestamp < c.startsAt || !allowanceProviders[providerId]) return false;
        if (!identity.isVerified(account, providerId)) return false;
        bytes32 commitment = identity.bindingOf(account, providerId).identityCommitment;
        uint256 periodStart = currentPeriodStart();
        return !_claimedThisPeriod(lastClaimAt[commitment], periodStart)
            && !_claimedThisPeriod(lastAccountClaimAt[account], periodStart)
            && claimedInPeriod[periodStart] + c.amountPerPeriod <= c.budgetPerPeriod
            && address(this).balance >= c.amountPerPeriod;
    }

    function _pay(address payable to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function _msgSender() internal view override(ContextUpgradeable, ERC2771ContextUpgradeable) returns (address) {
        return ERC2771ContextUpgradeable._msgSender();
    }

    function _msgData() internal view override(ContextUpgradeable, ERC2771ContextUpgradeable) returns (bytes calldata) {
        return ERC2771ContextUpgradeable._msgData();
    }

    function _contextSuffixLength()
        internal
        view
        override(ContextUpgradeable, ERC2771ContextUpgradeable)
        returns (uint256)
    {
        return ERC2771ContextUpgradeable._contextSuffixLength();
    }
}
