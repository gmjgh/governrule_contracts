// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title ValidatorRegistry
/// @notice Open validator admission for Universitas: anyone can apply with a stake in native uCredit; an on-chain
/// vote (the owner is the governance executor) admits or removes validators. Besu's QBFT reads the active set
/// through `getValidators()` once the chain switches to contract-based validator selection
/// (genesis `transitions`: `validatorselectionmode: contract`, `validatorcontractaddress`).
/// @dev QBFT tolerates f faulty validators out of 3f+1 and slows down past a few dozen validators, which is why
/// admission is by vote rather than fully permissionless.
contract ValidatorRegistry is Ownable, ReentrancyGuard {
    enum State {
        None,
        Applied,
        Active,
        Removed
    }

    struct Validator {
        State state;
        address operator; // who applied and receives the stake back
        uint256 stake;
        uint64 removedAt;
        string metadataURI; // node enode, organisation, contact
    }

    uint256 public minStake;
    uint64 public unbondingPeriod;
    uint256 public maxValidators;

    mapping(address validator => Validator) private _validators;
    address[] private _active;
    mapping(address validator => uint256) private _activeIndexPlusOne;
    address[] private _applicants;

    event Applied(address indexed validator, address indexed operator, uint256 stake, string metadataURI);
    event Admitted(address indexed validator);
    event Removed(address indexed validator, string reason);
    event Slashed(address indexed validator, uint256 amount, address to);
    event StakeWithdrawn(address indexed validator, address indexed operator, uint256 amount);
    event ApplicationWithdrawn(address indexed validator, address indexed operator, uint256 amount);
    event ParametersSet(uint256 minStake, uint64 unbondingPeriod, uint256 maxValidators);

    error InvalidState();
    error StakeTooLow();
    error LastValidator();
    error TooManyValidators();
    error NotOperator();
    error StillUnbonding();
    error TransferFailed();
    error NotValidatorKey();

    constructor(
        address governance,
        address[] memory initialValidators,
        uint256 minStake_,
        uint64 unbondingPeriod_,
        uint256 maxValidators_
    ) Ownable(governance) {
        _setParameters(minStake_, unbondingPeriod_, maxValidators_);
        for (uint256 i = 0; i < initialValidators.length; ++i) {
            Validator storage v = _validators[initialValidators[i]];
            if (v.state != State.None) revert InvalidState();
            v.state = State.Active;
            v.operator = initialValidators[i];
            _addActive(initialValidators[i]);
            emit Admitted(initialValidators[i]);
        }
    }

    function setParameters(uint256 minStake_, uint64 unbondingPeriod_, uint256 maxValidators_) external onlyOwner {
        _setParameters(minStake_, unbondingPeriod_, maxValidators_);
    }

    /// @notice What the node's key signs (EIP-191) to apply with this operator, on this chain and registry.
    function applicationDigest(address operator) public view returns (bytes32) {
        return MessageHashUtils.toEthSignedMessageHash(
            keccak256(abi.encode("universitas-validator-application", block.chainid, address(this), operator))
        );
    }

    /// @notice Apply to validate. `validator` is the node's signing address and `nodeSignature` its signature of
    /// `applicationDigest(msg.sender)`, so nobody can claim another node's address; the stake is paid in uCredit.
    function applyToValidate(address validator, string calldata metadataURI, bytes calldata nodeSignature)
        external
        payable
    {
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(applicationDigest(msg.sender), nodeSignature);
        if (err != ECDSA.RecoverError.NoError || signer != validator) revert NotValidatorKey();
        Validator storage v = _validators[validator];
        if (v.state == State.Applied || v.state == State.Active) revert InvalidState();
        if (v.state == State.Removed && v.stake > 0) revert InvalidState(); // withdraw the old stake first
        if (msg.value < minStake) revert StakeTooLow();
        _validators[validator] =
            Validator({state: State.Applied, operator: msg.sender, stake: msg.value, removedAt: 0, metadataURI: metadataURI});
        _applicants.push(validator);
        emit Applied(validator, msg.sender, msg.value, metadataURI);
    }

    /// @notice The operator takes back an application that was not admitted, with its stake, at once.
    function withdrawApplication(address validator) external nonReentrant {
        Validator storage v = _validators[validator];
        if (msg.sender != v.operator) revert NotOperator();
        if (v.state != State.Applied) revert InvalidState();
        uint256 amount = v.stake;
        address operator = v.operator;
        delete _validators[validator];
        (bool ok,) = operator.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit ApplicationWithdrawn(validator, operator, amount);
    }

    function admit(address validator) external onlyOwner {
        Validator storage v = _validators[validator];
        if (v.state != State.Applied) revert InvalidState();
        if (_active.length >= maxValidators) revert TooManyValidators();
        v.state = State.Active;
        _addActive(validator);
        emit Admitted(validator);
    }

    function remove(address validator, string calldata reason) external onlyOwner {
        Validator storage v = _validators[validator];
        if (v.state == State.Active) {
            if (_active.length == 1) revert LastValidator();
            _removeActive(validator);
        } else if (v.state != State.Applied) {
            revert InvalidState();
        }
        v.state = State.Removed;
        v.removedAt = uint64(block.timestamp);
        emit Removed(validator, reason);
    }

    function slash(address validator, uint256 amount, address to) external onlyOwner nonReentrant {
        Validator storage v = _validators[validator];
        if (amount > v.stake) amount = v.stake;
        v.stake -= amount;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Slashed(validator, amount, to);
    }

    function withdrawStake(address validator) external nonReentrant {
        Validator storage v = _validators[validator];
        if (msg.sender != v.operator) revert NotOperator();
        if (v.state != State.Removed) revert InvalidState();
        if (block.timestamp < v.removedAt + unbondingPeriod) revert StillUnbonding();
        uint256 amount = v.stake;
        v.stake = 0;
        (bool ok,) = v.operator.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit StakeWithdrawn(validator, v.operator, amount);
    }

    /// @notice Read by QBFT for every block once contract-based validator selection is on.
    function getValidators() external view returns (address[] memory) {
        return _active;
    }

    function validatorInfo(address account) external view returns (Validator memory) {
        return _validators[account];
    }

    function applicants() external view returns (address[] memory) {
        return _applicants;
    }

    function _setParameters(uint256 minStake_, uint64 unbondingPeriod_, uint256 maxValidators_) internal {
        if (maxValidators_ == 0) revert TooManyValidators();
        minStake = minStake_;
        unbondingPeriod = unbondingPeriod_;
        maxValidators = maxValidators_;
        emit ParametersSet(minStake_, unbondingPeriod_, maxValidators_);
    }

    function _addActive(address account) internal {
        _active.push(account);
        _activeIndexPlusOne[account] = _active.length;
    }

    function _removeActive(address account) internal {
        uint256 index = _activeIndexPlusOne[account] - 1;
        address last = _active[_active.length - 1];
        _active[index] = last;
        _activeIndexPlusOne[last] = index + 1;
        _active.pop();
        delete _activeIndexPlusOne[account];
    }
}
