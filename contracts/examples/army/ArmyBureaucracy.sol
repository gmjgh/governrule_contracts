// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {UkrainianArmyRanks} from "./UkrainianArmyRanks.sol";

abstract contract ArmyAdministrativeAccess is Ownable {
    UkrainianArmyRanks public immutable army;

    error ArmyRankHolderRequired();
    error ArmyRankRequired(UkrainianArmyRanks.Rank minimumRank);
    error DirectOfficerRequired();
    error SuperiorRequired();
    error NotAuthorized();
    error InvalidState();
    error InvalidInput();
    error ZeroAddress();

    constructor(UkrainianArmyRanks army_, address initialOwner) Ownable(initialOwner) {
        if (address(army_) == address(0)) revert ZeroAddress();
        army = army_;
    }

    modifier onlyRankHolder() {
        if (!_isRankHolder(msg.sender)) revert ArmyRankHolderRequired();
        _;
    }

    modifier onlyRankAtLeast(UkrainianArmyRanks.Rank minimumRank) {
        _requireRankAtLeast(msg.sender, minimumRank);
        _;
    }

    function _isRankHolder(address account) internal view returns (bool) {
        return army.highestRankOf(account) != UkrainianArmyRanks.Rank.Unset;
    }

    function _requireRankAtLeast(address account, UkrainianArmyRanks.Rank minimumRank) internal view {
        if (uint8(army.highestRankOf(account)) < uint8(minimumRank)) revert ArmyRankRequired(minimumRank);
    }

    function _requireSuperiorTo(address account) internal view {
        if (uint8(army.highestRankOf(msg.sender)) <= uint8(army.highestRankOf(account))) revert SuperiorRequired();
    }

    function _isDirectOfficerOf(address officer, address subordinate) internal view returns (bool) {
        uint256 officerTokenId = army.directOfficerTokenOf(subordinate);
        if (officerTokenId == 0) return false;

        try army.ownerOf(officerTokenId) returns (address holder) {
            return holder == officer;
        } catch {
            return false;
        }
    }

    function _canAdminister(address account, UkrainianArmyRanks.Rank fallbackRank) internal view returns (bool) {
        return _isDirectOfficerOf(msg.sender, account)
            || uint8(army.highestRankOf(msg.sender)) >= uint8(fallbackRank)
            || msg.sender == owner();
    }
}

contract ArmyUnitRegistry is ArmyAdministrativeAccess {
    struct Unit {
        bytes32 parentUnitId;
        uint256 commanderTokenId;
        address clerk;
        string metadataURI;
        bool active;
        uint64 createdAt;
    }

    struct UnitAssignment {
        bytes32 unitId;
        bytes32 dutyRole;
        bool active;
        uint64 assignedAt;
        address assignedBy;
    }

    mapping(bytes32 unitId => Unit) public units;
    mapping(address account => UnitAssignment) public assignmentOf;
    mapping(bytes32 unitId => uint256) public unitMemberCount;

    event UnitCreated(bytes32 indexed unitId, bytes32 indexed parentUnitId, uint256 indexed commanderTokenId);
    event UnitUpdated(bytes32 indexed unitId, bytes32 indexed parentUnitId, uint256 indexed commanderTokenId);
    event UnitClerkSet(bytes32 indexed unitId, address indexed clerk);
    event UnitStatusSet(bytes32 indexed unitId, bool active);
    event UnitAssigned(address indexed account, bytes32 indexed unitId, bytes32 indexed dutyRole);
    event UnitRemoved(address indexed account, bytes32 indexed unitId);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function createUnit(
        bytes32 unitId,
        bytes32 parentUnitId,
        uint256 commanderTokenId,
        address clerk,
        string calldata metadataURI
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        if (unitId == bytes32(0) || units[unitId].createdAt != 0) revert InvalidInput();
        if (parentUnitId != bytes32(0) && !units[parentUnitId].active) revert InvalidState();
        _requireCommanderToken(commanderTokenId);
        if (clerk != address(0) && !_isRankHolder(clerk)) revert ArmyRankHolderRequired();

        units[unitId] = Unit({
            parentUnitId: parentUnitId,
            commanderTokenId: commanderTokenId,
            clerk: clerk,
            metadataURI: metadataURI,
            active: true,
            createdAt: uint64(block.timestamp)
        });

        emit UnitCreated(unitId, parentUnitId, commanderTokenId);
        if (clerk != address(0)) emit UnitClerkSet(unitId, clerk);
    }

    function updateUnit(
        bytes32 unitId,
        bytes32 parentUnitId,
        uint256 commanderTokenId,
        string calldata metadataURI
    ) external {
        _requireUnitCommand(unitId);
        if (parentUnitId != bytes32(0) && !units[parentUnitId].active) revert InvalidState();
        _requireCommanderToken(commanderTokenId);

        Unit storage unit = units[unitId];
        unit.parentUnitId = parentUnitId;
        unit.commanderTokenId = commanderTokenId;
        unit.metadataURI = metadataURI;

        emit UnitUpdated(unitId, parentUnitId, commanderTokenId);
    }

    function setUnitClerk(bytes32 unitId, address clerk) external {
        _requireUnitCommand(unitId);
        if (clerk != address(0) && !_isRankHolder(clerk)) revert ArmyRankHolderRequired();

        units[unitId].clerk = clerk;
        emit UnitClerkSet(unitId, clerk);
    }

    function setUnitStatus(bytes32 unitId, bool active) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        _requireExistingUnit(unitId);
        units[unitId].active = active;
        emit UnitStatusSet(unitId, active);
    }

    function assignToUnit(address account, bytes32 unitId, bytes32 dutyRole) external {
        if (account == address(0)) revert ZeroAddress();
        _requireActiveUnit(unitId);
        if (!_isRankHolder(account)) revert ArmyRankHolderRequired();
        if (!_canAdminUnit(unitId)) revert NotAuthorized();

        _clearAssignment(account);
        assignmentOf[account] = UnitAssignment({
            unitId: unitId,
            dutyRole: dutyRole,
            active: true,
            assignedAt: uint64(block.timestamp),
            assignedBy: msg.sender
        });
        unitMemberCount[unitId] += 1;

        emit UnitAssigned(account, unitId, dutyRole);
    }

    function removeFromUnit(address account) external {
        if (account == address(0)) revert ZeroAddress();
        bytes32 unitId = assignmentOf[account].unitId;
        if (unitId == bytes32(0)) revert InvalidState();
        if (!_canAdminUnit(unitId) && !_canAdminister(account, UkrainianArmyRanks.Rank.Captain)) revert NotAuthorized();

        _clearAssignment(account);
        emit UnitRemoved(account, unitId);
    }

    function commanderOf(bytes32 unitId) external view returns (address) {
        _requireExistingUnit(unitId);
        return army.ownerOf(units[unitId].commanderTokenId);
    }

    function canAdminUnit(address account, bytes32 unitId) external view returns (bool) {
        return _canAdminUnitFor(account, unitId);
    }

    function _clearAssignment(address account) internal {
        UnitAssignment storage assignment = assignmentOf[account];
        if (!assignment.active) return;

        unitMemberCount[assignment.unitId] -= 1;
        delete assignmentOf[account];
    }

    function _requireCommanderToken(uint256 commanderTokenId) internal view {
        if (commanderTokenId == 0) revert InvalidInput();
        army.ownerOf(commanderTokenId);
        if (uint8(army.rankOf(commanderTokenId)) < uint8(UkrainianArmyRanks.Rank.Lieutenant)) {
            revert ArmyRankRequired(UkrainianArmyRanks.Rank.Lieutenant);
        }
    }

    function _requireExistingUnit(bytes32 unitId) internal view {
        if (unitId == bytes32(0) || units[unitId].createdAt == 0) revert InvalidInput();
    }

    function _requireActiveUnit(bytes32 unitId) internal view {
        _requireExistingUnit(unitId);
        if (!units[unitId].active) revert InvalidState();
    }

    function _requireUnitCommand(bytes32 unitId) internal view {
        _requireExistingUnit(unitId);
        if (!_canCommandUnit(unitId)) revert NotAuthorized();
    }

    function _canAdminUnit(bytes32 unitId) internal view returns (bool) {
        return _canAdminUnitFor(msg.sender, unitId);
    }

    function _canCommandUnit(bytes32 unitId) internal view returns (bool) {
        return _canCommandUnitFor(msg.sender, unitId);
    }

    function _canAdminUnitFor(address account, bytes32 unitId) internal view returns (bool) {
        Unit storage unit = units[unitId];
        if (unit.createdAt == 0) return false;
        if (account == owner()) return true;
        if (account == unit.clerk) return true;
        if (uint8(army.highestRankOf(account)) >= uint8(UkrainianArmyRanks.Rank.Major)) return true;

        try army.ownerOf(unit.commanderTokenId) returns (address commander) {
            return commander == account;
        } catch {
            return false;
        }
    }

    function _canCommandUnitFor(address account, bytes32 unitId) internal view returns (bool) {
        Unit storage unit = units[unitId];
        if (unit.createdAt == 0) return false;
        if (account == owner()) return true;
        if (uint8(army.highestRankOf(account)) >= uint8(UkrainianArmyRanks.Rank.Major)) return true;

        try army.ownerOf(unit.commanderTokenId) returns (address commander) {
            return commander == account;
        } catch {
            return false;
        }
    }
}

contract ActingAppointments is ArmyAdministrativeAccess {
    struct Appointment {
        address principal;
        address delegate;
        bytes32 unitId;
        bytes32 authorityHash;
        uint64 validUntil;
        bool active;
        address grantedBy;
        uint64 grantedAt;
    }

    uint256 private _nextAppointmentId = 1;
    mapping(uint256 appointmentId => Appointment) public appointments;
    mapping(address principal => mapping(address delegate => uint256)) public activeAppointmentOf;

    event AppointmentGranted(
        uint256 indexed appointmentId,
        address indexed principal,
        address indexed delegate,
        bytes32 unitId,
        uint64 validUntil
    );
    event AppointmentRevoked(uint256 indexed appointmentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function grantAppointment(
        address principal,
        address delegate,
        bytes32 unitId,
        bytes32 authorityHash,
        uint64 validUntil
    ) external returns (uint256 appointmentId) {
        if (principal == address(0) || delegate == address(0)) revert ZeroAddress();
        if (!_isRankHolder(principal) || !_isRankHolder(delegate)) revert ArmyRankHolderRequired();
        if (validUntil <= block.timestamp) revert InvalidInput();
        if (msg.sender != principal && !_canAdminister(principal, UkrainianArmyRanks.Rank.Major)) revert NotAuthorized();
        if (uint8(army.highestRankOf(delegate)) > uint8(army.highestRankOf(principal))) revert SuperiorRequired();

        uint256 previousAppointmentId = activeAppointmentOf[principal][delegate];
        if (previousAppointmentId != 0) appointments[previousAppointmentId].active = false;

        appointmentId = _nextAppointmentId++;
        appointments[appointmentId] = Appointment({
            principal: principal,
            delegate: delegate,
            unitId: unitId,
            authorityHash: authorityHash,
            validUntil: validUntil,
            active: true,
            grantedBy: msg.sender,
            grantedAt: uint64(block.timestamp)
        });
        activeAppointmentOf[principal][delegate] = appointmentId;

        emit AppointmentGranted(appointmentId, principal, delegate, unitId, validUntil);
    }

    function revokeAppointment(uint256 appointmentId) external {
        Appointment storage appointment = appointments[appointmentId];
        if (!appointment.active) revert InvalidState();
        if (
            msg.sender != appointment.principal && msg.sender != appointment.delegate
                && msg.sender != appointment.grantedBy
                && !_canAdminister(appointment.principal, UkrainianArmyRanks.Rank.Major)
        ) {
            revert NotAuthorized();
        }

        appointment.active = false;
        if (activeAppointmentOf[appointment.principal][appointment.delegate] == appointmentId) {
            delete activeAppointmentOf[appointment.principal][appointment.delegate];
        }

        emit AppointmentRevoked(appointmentId, msg.sender);
    }

    function canActFor(address delegate, address principal, bytes32 unitId) external view returns (bool) {
        uint256 appointmentId = activeAppointmentOf[principal][delegate];
        if (appointmentId == 0) return false;

        Appointment storage appointment = appointments[appointmentId];
        if (!appointment.active || appointment.validUntil < block.timestamp) return false;
        return appointment.unitId == bytes32(0) || appointment.unitId == unitId;
    }
}

contract ServiceStatusRegistry is ArmyAdministrativeAccess {
    enum ServiceStatus {
        Available,
        OnDuty,
        Leave,
        Medical,
        Training,
        Detached,
        Suspended,
        Missing,
        Discharged
    }

    struct StatusRecord {
        ServiceStatus status;
        bytes32 reasonHash;
        uint64 since;
        uint64 until;
        address setBy;
        bool active;
    }

    mapping(address account => StatusRecord) public currentStatusOf;

    event ServiceStatusSet(
        address indexed account,
        ServiceStatus indexed status,
        bytes32 indexed reasonHash,
        uint64 until,
        address setBy
    );

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function setServiceStatus(
        address account,
        ServiceStatus status,
        bytes32 reasonHash,
        uint64 until
    ) external {
        if (account == address(0)) revert ZeroAddress();
        if (!_isRankHolder(account)) revert ArmyRankHolderRequired();
        if (!_canSetStatus(account, status)) revert NotAuthorized();
        if (until != 0 && until <= block.timestamp) revert InvalidInput();

        currentStatusOf[account] = StatusRecord({
            status: status,
            reasonHash: reasonHash,
            since: uint64(block.timestamp),
            until: until,
            setBy: msg.sender,
            active: true
        });

        emit ServiceStatusSet(account, status, reasonHash, until, msg.sender);
    }

    function effectiveStatusOf(address account) external view returns (ServiceStatus) {
        StatusRecord storage record = currentStatusOf[account];
        if (!record.active) return ServiceStatus.Available;
        if (record.until != 0 && record.until < block.timestamp) return ServiceStatus.Available;
        return record.status;
    }

    function _canSetStatus(address account, ServiceStatus status) internal view returns (bool) {
        if (status == ServiceStatus.Suspended || status == ServiceStatus.Discharged || status == ServiceStatus.Missing) {
            return _canAdminister(account, UkrainianArmyRanks.Rank.Major);
        }
        if (msg.sender == account) {
            return status == ServiceStatus.Available || status == ServiceStatus.OnDuty || status == ServiceStatus.Training;
        }
        return _canAdminister(account, UkrainianArmyRanks.Rank.Captain);
    }
}

contract DocumentRouting is ArmyAdministrativeAccess {
    enum Classification {
        Unclassified,
        Internal,
        Restricted,
        Confidential
    }

    enum FileState {
        Draft,
        Submitted,
        Endorsed,
        Returned,
        Approved,
        Rejected,
        Archived
    }

    struct StaffFile {
        address originator;
        address responsible;
        bytes32 unitId;
        bytes32 documentType;
        bytes32 dataHash;
        string uri;
        Classification classification;
        FileState state;
        uint64 dueAt;
        uint64 createdAt;
        uint64 closedAt;
    }

    uint256 private _nextFileId = 1;
    mapping(uint256 fileId => StaffFile) public files;
    mapping(uint256 fileId => mapping(address account => bool)) public acknowledgedBy;
    mapping(uint256 fileId => mapping(address account => bytes32)) public endorsementHashOf;

    event FileOpened(
        uint256 indexed fileId,
        address indexed originator,
        address indexed responsible,
        bytes32 unitId,
        bytes32 documentType
    );
    event FileAcknowledged(uint256 indexed fileId, address indexed account);
    event FileEndorsed(uint256 indexed fileId, address indexed account, bytes32 endorsementHash);
    event FileRouted(uint256 indexed fileId, address indexed responsible, uint64 dueAt);
    event FileStateChanged(uint256 indexed fileId, FileState indexed state, address indexed actor);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function openFile(
        address responsible,
        bytes32 unitId,
        bytes32 documentType,
        bytes32 dataHash,
        string calldata uri,
        Classification classification,
        uint64 dueAt
    ) external onlyRankHolder returns (uint256 fileId) {
        if (responsible == address(0)) revert ZeroAddress();
        if (!_isRankHolder(responsible)) revert ArmyRankHolderRequired();
        if (dueAt != 0 && dueAt <= block.timestamp) revert InvalidInput();
        _requireClassificationAuthority(classification);

        fileId = _nextFileId++;
        files[fileId] = StaffFile({
            originator: msg.sender,
            responsible: responsible,
            unitId: unitId,
            documentType: documentType,
            dataHash: dataHash,
            uri: uri,
            classification: classification,
            state: FileState.Submitted,
            dueAt: dueAt,
            createdAt: uint64(block.timestamp),
            closedAt: 0
        });

        emit FileOpened(fileId, msg.sender, responsible, unitId, documentType);
    }

    function acknowledgeFile(uint256 fileId) external onlyRankHolder {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && msg.sender != staffFile.originator) {
            if (!_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) revert NotAuthorized();
        }

        acknowledgedBy[fileId][msg.sender] = true;
        emit FileAcknowledged(fileId, msg.sender);
    }

    function endorseFile(uint256 fileId, bytes32 endorsementHash) external onlyRankHolder {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = endorsementHash;
        staffFile.state = FileState.Endorsed;
        emit FileEndorsed(fileId, msg.sender, endorsementHash);
        emit FileStateChanged(fileId, FileState.Endorsed, msg.sender);
    }

    function routeFile(uint256 fileId, address responsible, uint64 dueAt) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (responsible == address(0)) revert ZeroAddress();
        if (!_isRankHolder(responsible)) revert ArmyRankHolderRequired();
        if (dueAt != 0 && dueAt <= block.timestamp) revert InvalidInput();
        if (msg.sender != staffFile.originator && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        staffFile.responsible = responsible;
        staffFile.dueAt = dueAt;
        staffFile.state = FileState.Submitted;

        emit FileRouted(fileId, responsible, dueAt);
    }

    function returnFile(uint256 fileId, bytes32 reasonHash) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.responsible && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = reasonHash;
        staffFile.state = FileState.Returned;
        emit FileStateChanged(fileId, FileState.Returned, msg.sender);
    }

    function closeFile(uint256 fileId, bool approved, bytes32 decisionHash) external {
        StaffFile storage staffFile = files[fileId];
        if (!_isOpen(staffFile.state)) revert InvalidState();
        if (msg.sender != staffFile.originator && !_canAdminister(staffFile.responsible, UkrainianArmyRanks.Rank.Captain)) {
            revert NotAuthorized();
        }

        endorsementHashOf[fileId][msg.sender] = decisionHash;
        staffFile.state = approved ? FileState.Approved : FileState.Rejected;
        staffFile.closedAt = uint64(block.timestamp);

        emit FileStateChanged(fileId, staffFile.state, msg.sender);
    }

    function archiveFile(uint256 fileId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        StaffFile storage staffFile = files[fileId];
        if (staffFile.state != FileState.Approved && staffFile.state != FileState.Rejected) revert InvalidState();

        staffFile.state = FileState.Archived;
        emit FileStateChanged(fileId, FileState.Archived, msg.sender);
    }

    function _isOpen(FileState state) internal pure returns (bool) {
        return state == FileState.Submitted || state == FileState.Endorsed || state == FileState.Returned;
    }

    function _requireClassificationAuthority(Classification classification) internal view {
        if (classification == Classification.Confidential) {
            _requireRankAtLeast(msg.sender, UkrainianArmyRanks.Rank.Captain);
        } else if (classification == Classification.Restricted) {
            _requireRankAtLeast(msg.sender, UkrainianArmyRanks.Rank.Sergeant);
        }
    }
}

contract PropertyBook is ArmyAdministrativeAccess {
    enum CustodyState {
        Registered,
        TransferPending,
        InCustody,
        WrittenOff
    }

    struct PropertyItem {
        bytes32 itemType;
        bytes32 serialHash;
        bytes32 metadataHash;
        address custodian;
        address pendingCustodian;
        CustodyState state;
        uint64 registeredAt;
        uint64 updatedAt;
    }

    uint256 private _nextItemId = 1;
    mapping(uint256 itemId => PropertyItem) public items;

    event PropertyRegistered(uint256 indexed itemId, bytes32 indexed itemType, address indexed custodian);
    event CustodyTransferStarted(uint256 indexed itemId, address indexed from, address indexed to);
    event CustodyAccepted(uint256 indexed itemId, address indexed custodian);
    event PropertyWrittenOff(uint256 indexed itemId, address indexed actor, bytes32 reasonHash);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyAdministrativeAccess(army_, initialOwner) {}

    function registerProperty(
        bytes32 itemType,
        bytes32 serialHash,
        bytes32 metadataHash,
        address custodian
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 itemId) {
        if (custodian == address(0)) revert ZeroAddress();
        if (!_isRankHolder(custodian)) revert ArmyRankHolderRequired();

        itemId = _nextItemId++;
        items[itemId] = PropertyItem({
            itemType: itemType,
            serialHash: serialHash,
            metadataHash: metadataHash,
            custodian: custodian,
            pendingCustodian: address(0),
            state: CustodyState.Registered,
            registeredAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp)
        });

        emit PropertyRegistered(itemId, itemType, custodian);
    }

    function startCustodyTransfer(uint256 itemId, address nextCustodian) external {
        PropertyItem storage item = items[itemId];
        if (item.custodian == address(0) || item.state == CustodyState.WrittenOff) revert InvalidState();
        if (nextCustodian == address(0)) revert ZeroAddress();
        if (!_isRankHolder(nextCustodian)) revert ArmyRankHolderRequired();
        if (msg.sender != item.custodian && !_canAdminister(item.custodian, UkrainianArmyRanks.Rank.Sergeant)) {
            revert NotAuthorized();
        }

        item.pendingCustodian = nextCustodian;
        item.state = CustodyState.TransferPending;
        item.updatedAt = uint64(block.timestamp);

        emit CustodyTransferStarted(itemId, item.custodian, nextCustodian);
    }

    function acceptCustody(uint256 itemId) external {
        PropertyItem storage item = items[itemId];
        if (item.state != CustodyState.TransferPending || item.pendingCustodian != msg.sender) revert InvalidState();

        item.custodian = msg.sender;
        item.pendingCustodian = address(0);
        item.state = CustodyState.InCustody;
        item.updatedAt = uint64(block.timestamp);

        emit CustodyAccepted(itemId, msg.sender);
    }

    function writeOffProperty(uint256 itemId, bytes32 reasonHash) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        PropertyItem storage item = items[itemId];
        if (item.custodian == address(0) || item.state == CustodyState.WrittenOff) revert InvalidState();

        item.state = CustodyState.WrittenOff;
        item.pendingCustodian = address(0);
        item.updatedAt = uint64(block.timestamp);

        emit PropertyWrittenOff(itemId, msg.sender, reasonHash);
    }
}
