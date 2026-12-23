// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {UkrainianArmyRanks} from "./UkrainianArmyRanks.sol";

abstract contract ArmyDocumentAccess is Ownable {
    UkrainianArmyRanks public immutable army;

    error ArmyRankRequired(UkrainianArmyRanks.Rank minimumRank);
    error ArmyRankHolderRequired();
    error SuperiorRequired();
    error NotDocumentParty();
    error InvalidState();
    error ZeroAddress();
    /// Separation of duties: the person who wrote or approved a document cannot also review, approve or pay it.
    error SamePerson();

    constructor(UkrainianArmyRanks army_, address initialOwner) Ownable(initialOwner) {
        if (address(army_) == address(0)) revert ZeroAddress();
        army = army_;
    }

    modifier onlyRankHolder() {
        if (army.highestRankOf(msg.sender) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();
        _;
    }

    modifier onlyRankAtLeast(UkrainianArmyRanks.Rank minimumRank) {
        if (uint8(army.highestRankOf(msg.sender)) < uint8(minimumRank)) revert ArmyRankRequired(minimumRank);
        _;
    }

    function _requireSuperiorTo(address account) internal view {
        if (uint8(army.highestRankOf(msg.sender)) <= uint8(army.highestRankOf(account))) revert SuperiorRequired();
    }
}

contract IdentityDocuments is ArmyDocumentAccess {
    struct IdentityDocument {
        address subject;
        uint256 rankTokenId;
        bytes32 dataHash;
        string uri;
        bool active;
        address issuedBy;
        uint64 issuedAt;
    }

    uint256 private _nextDocumentId = 1;
    mapping(uint256 documentId => IdentityDocument) public documents;

    event IdentityIssued(uint256 indexed documentId, address indexed subject, uint256 indexed rankTokenId);
    event IdentityRevoked(uint256 indexed documentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueIdentity(
        address subject,
        uint256 rankTokenId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 documentId) {
        if (subject == address(0)) revert ZeroAddress();
        if (army.ownerOf(rankTokenId) != subject) revert NotDocumentParty();

        documentId = _nextDocumentId++;
        documents[documentId] = IdentityDocument({
            subject: subject,
            rankTokenId: rankTokenId,
            dataHash: dataHash,
            uri: uri,
            active: true,
            issuedBy: msg.sender,
            issuedAt: uint64(block.timestamp)
        });

        emit IdentityIssued(documentId, subject, rankTokenId);
    }

    function revokeIdentity(uint256 documentId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain) {
        IdentityDocument storage document = documents[documentId];
        if (!document.active) revert InvalidState();

        document.active = false;
        emit IdentityRevoked(documentId, msg.sender);
    }
}

contract Certificates is ArmyDocumentAccess {
    struct Certificate {
        address subject;
        bytes32 certificateType;
        bytes32 dataHash;
        string uri;
        bool active;
        address issuedBy;
        uint64 issuedAt;
    }

    uint256 private _nextCertificateId = 1;
    mapping(uint256 certificateId => Certificate) public certificates;

    event CertificateIssued(uint256 indexed certificateId, address indexed subject, bytes32 indexed certificateType);
    event CertificateVoided(uint256 indexed certificateId, address indexed voidedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueCertificate(
        address subject,
        bytes32 certificateType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 certificateId) {
        if (subject == address(0)) revert ZeroAddress();
        if (army.highestRankOf(subject) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        certificateId = _nextCertificateId++;
        certificates[certificateId] = Certificate({
            subject: subject,
            certificateType: certificateType,
            dataHash: dataHash,
            uri: uri,
            active: true,
            issuedBy: msg.sender,
            issuedAt: uint64(block.timestamp)
        });

        emit CertificateIssued(certificateId, subject, certificateType);
    }

    function voidCertificate(uint256 certificateId) external {
        Certificate storage certificate = certificates[certificateId];
        if (!certificate.active) revert InvalidState();
        if (msg.sender != certificate.issuedBy) {
            if (uint8(army.highestRankOf(msg.sender)) < uint8(UkrainianArmyRanks.Rank.Captain)) {
                revert ArmyRankRequired(UkrainianArmyRanks.Rank.Captain);
            }
        }

        certificate.active = false;
        emit CertificateVoided(certificateId, msg.sender);
    }
}

contract Reports is ArmyDocumentAccess {
    enum ReviewState {
        Submitted,
        Accepted,
        Rejected
    }

    struct Report {
        address author;
        bytes32 reportType;
        bytes32 dataHash;
        string uri;
        ReviewState state;
        address reviewedBy;
        bytes32 reviewHash;
        uint64 submittedAt;
        uint64 reviewedAt;
    }

    uint256 private _nextReportId = 1;
    mapping(uint256 reportId => Report) public reports;

    event ReportSubmitted(uint256 indexed reportId, address indexed author, bytes32 indexed reportType);
    event ReportReviewed(uint256 indexed reportId, address indexed reviewer, ReviewState state);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function submitReport(
        bytes32 reportType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankHolder returns (uint256 reportId) {
        reportId = _nextReportId++;
        reports[reportId] = Report({
            author: msg.sender,
            reportType: reportType,
            dataHash: dataHash,
            uri: uri,
            state: ReviewState.Submitted,
            reviewedBy: address(0),
            reviewHash: bytes32(0),
            submittedAt: uint64(block.timestamp),
            reviewedAt: 0
        });

        emit ReportSubmitted(reportId, msg.sender, reportType);
    }

    function reviewReport(
        uint256 reportId,
        bool accepted,
        bytes32 reviewHash
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        Report storage report = reports[reportId];
        if (report.state != ReviewState.Submitted) revert InvalidState();
        if (report.author == msg.sender) revert SamePerson();

        report.state = accepted ? ReviewState.Accepted : ReviewState.Rejected;
        report.reviewedBy = msg.sender;
        report.reviewHash = reviewHash;
        report.reviewedAt = uint64(block.timestamp);

        emit ReportReviewed(reportId, msg.sender, report.state);
    }
}

contract Orders is ArmyDocumentAccess {
    enum OrderState {
        Issued,
        Acknowledged,
        Executed,
        Cancelled
    }

    struct Order {
        address issuer;
        address recipient;
        bytes32 unitId;
        bytes32 dataHash;
        string uri;
        OrderState state;
        uint64 issuedAt;
        uint64 acknowledgedAt;
        uint64 closedAt;
    }

    uint256 private _nextOrderId = 1;
    mapping(uint256 orderId => Order) public orders;

    event OrderIssued(uint256 indexed orderId, address indexed issuer, address indexed recipient, bytes32 unitId);
    event OrderAcknowledged(uint256 indexed orderId, address indexed recipient);
    event OrderClosed(uint256 indexed orderId, address indexed closedBy, OrderState state);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function issueOrder(
        address recipient,
        bytes32 unitId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 orderId) {
        if (recipient != address(0)) _requireSuperiorTo(recipient);

        orderId = _nextOrderId++;
        orders[orderId] = Order({
            issuer: msg.sender,
            recipient: recipient,
            unitId: unitId,
            dataHash: dataHash,
            uri: uri,
            state: OrderState.Issued,
            issuedAt: uint64(block.timestamp),
            acknowledgedAt: 0,
            closedAt: 0
        });

        emit OrderIssued(orderId, msg.sender, recipient, unitId);
    }

    function acknowledgeOrder(uint256 orderId) external onlyRankHolder {
        Order storage order = orders[orderId];
        if (order.state != OrderState.Issued) revert InvalidState();
        if (order.recipient != address(0) && order.recipient != msg.sender) revert NotDocumentParty();

        order.state = OrderState.Acknowledged;
        order.acknowledgedAt = uint64(block.timestamp);

        emit OrderAcknowledged(orderId, msg.sender);
    }

    function closeOrder(uint256 orderId, bool executed) external {
        Order storage order = orders[orderId];
        if (order.state != OrderState.Issued && order.state != OrderState.Acknowledged) revert InvalidState();
        if (msg.sender != order.issuer) _requireSuperiorTo(order.issuer);

        order.state = executed ? OrderState.Executed : OrderState.Cancelled;
        order.closedAt = uint64(block.timestamp);

        emit OrderClosed(orderId, msg.sender, order.state);
    }
}

contract CombatLogs is ArmyDocumentAccess {
    struct CombatLog {
        address author;
        bytes32 operationId;
        bytes32 dataHash;
        string uri;
        bool verified;
        address verifiedBy;
        uint64 createdAt;
        uint64 verifiedAt;
    }

    uint256 private _nextLogId = 1;
    mapping(uint256 logId => CombatLog) public logs;

    event CombatLogAdded(uint256 indexed logId, address indexed author, bytes32 indexed operationId);
    event CombatLogVerified(uint256 indexed logId, address indexed verifiedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function addCombatLog(
        bytes32 operationId,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 logId) {
        logId = _nextLogId++;
        logs[logId] = CombatLog({
            author: msg.sender,
            operationId: operationId,
            dataHash: dataHash,
            uri: uri,
            verified: false,
            verifiedBy: address(0),
            createdAt: uint64(block.timestamp),
            verifiedAt: 0
        });

        emit CombatLogAdded(logId, msg.sender, operationId);
    }

    function verifyCombatLog(uint256 logId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        CombatLog storage logEntry = logs[logId];
        if (logEntry.verified) revert InvalidState();

        logEntry.verified = true;
        logEntry.verifiedBy = msg.sender;
        logEntry.verifiedAt = uint64(block.timestamp);

        emit CombatLogVerified(logId, msg.sender);
    }
}

contract HandoverActs is ArmyDocumentAccess {
    struct HandoverAct {
        address from;
        address to;
        bytes32 assetHash;
        string uri;
        bool fromSigned;
        bool toSigned;
        bool closed;
        address closedBy;
        uint64 createdAt;
        uint64 closedAt;
    }

    uint256 private _nextActId = 1;
    mapping(uint256 actId => HandoverAct) public acts;

    event HandoverCreated(uint256 indexed actId, address indexed from, address indexed to);
    event HandoverSigned(uint256 indexed actId, address indexed signer);
    event HandoverClosed(uint256 indexed actId, address indexed closedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function createHandover(
        address from,
        address to,
        bytes32 assetHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Sergeant) returns (uint256 actId) {
        if (from == address(0) || to == address(0)) revert ZeroAddress();
        if (army.highestRankOf(from) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();
        if (army.highestRankOf(to) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        actId = _nextActId++;
        acts[actId] = HandoverAct({
            from: from,
            to: to,
            assetHash: assetHash,
            uri: uri,
            fromSigned: false,
            toSigned: false,
            closed: false,
            closedBy: address(0),
            createdAt: uint64(block.timestamp),
            closedAt: 0
        });

        emit HandoverCreated(actId, from, to);
    }

    function signHandover(uint256 actId) external {
        HandoverAct storage act = acts[actId];
        if (act.closed) revert InvalidState();

        if (msg.sender == act.from) {
            act.fromSigned = true;
        } else if (msg.sender == act.to) {
            act.toSigned = true;
        } else {
            revert NotDocumentParty();
        }

        emit HandoverSigned(actId, msg.sender);
    }

    function closeHandover(uint256 actId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) {
        HandoverAct storage act = acts[actId];
        if (act.closed || !act.fromSigned || !act.toSigned) revert InvalidState();

        act.closed = true;
        act.closedBy = msg.sender;
        act.closedAt = uint64(block.timestamp);

        emit HandoverClosed(actId, msg.sender);
    }
}

contract Invoices is ArmyDocumentAccess {
    enum InvoiceState {
        Submitted,
        Approved,
        Rejected,
        Paid
    }

    struct Invoice {
        address submitter;
        address vendor;
        uint256 amount;
        bytes32 currency;
        bytes32 dataHash;
        string uri;
        InvoiceState state;
        address approvedBy;
        address paidBy;
        uint64 submittedAt;
    }

    uint256 private _nextInvoiceId = 1;
    mapping(uint256 invoiceId => Invoice) public invoices;

    event InvoiceSubmitted(uint256 indexed invoiceId, address indexed submitter, address indexed vendor, uint256 amount);
    event InvoiceReviewed(uint256 indexed invoiceId, address indexed reviewer, InvoiceState state);
    event InvoicePaid(uint256 indexed invoiceId, address indexed paidBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function submitInvoice(
        address vendor,
        uint256 amount,
        bytes32 currency,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankHolder returns (uint256 invoiceId) {
        if (vendor == address(0)) revert ZeroAddress();

        invoiceId = _nextInvoiceId++;
        invoices[invoiceId] = Invoice({
            submitter: msg.sender,
            vendor: vendor,
            amount: amount,
            currency: currency,
            dataHash: dataHash,
            uri: uri,
            state: InvoiceState.Submitted,
            approvedBy: address(0),
            paidBy: address(0),
            submittedAt: uint64(block.timestamp)
        });

        emit InvoiceSubmitted(invoiceId, msg.sender, vendor, amount);
    }

    function reviewInvoice(uint256 invoiceId, bool approved)
        external
        onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain)
    {
        Invoice storage invoice = invoices[invoiceId];
        if (invoice.state != InvoiceState.Submitted) revert InvalidState();
        if (invoice.submitter == msg.sender) revert SamePerson();

        invoice.state = approved ? InvoiceState.Approved : InvoiceState.Rejected;
        invoice.approvedBy = msg.sender;

        emit InvoiceReviewed(invoiceId, msg.sender, invoice.state);
    }

    function markInvoicePaid(uint256 invoiceId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) {
        Invoice storage invoice = invoices[invoiceId];
        if (invoice.state != InvoiceState.Approved) revert InvalidState();
        if (invoice.submitter == msg.sender || invoice.approvedBy == msg.sender) revert SamePerson();

        invoice.state = InvoiceState.Paid;
        invoice.paidBy = msg.sender;

        emit InvoicePaid(invoiceId, msg.sender);
    }
}

contract LegalDocuments is ArmyDocumentAccess {
    struct LegalDocument {
        address subject;
        bytes32 documentType;
        bytes32 dataHash;
        string uri;
        bool active;
        address registeredBy;
        uint64 registeredAt;
    }

    uint256 private _nextLegalDocumentId = 1;
    mapping(uint256 documentId => LegalDocument) public legalDocuments;

    event LegalDocumentRegistered(uint256 indexed documentId, address indexed subject, bytes32 indexed documentType);
    event LegalDocumentRevoked(uint256 indexed documentId, address indexed revokedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner) ArmyDocumentAccess(army_, initialOwner) {}

    function registerLegalDocument(
        address subject,
        bytes32 documentType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Major) returns (uint256 documentId) {
        if (subject == address(0)) revert ZeroAddress();

        documentId = _nextLegalDocumentId++;
        legalDocuments[documentId] = LegalDocument({
            subject: subject,
            documentType: documentType,
            dataHash: dataHash,
            uri: uri,
            active: true,
            registeredBy: msg.sender,
            registeredAt: uint64(block.timestamp)
        });

        emit LegalDocumentRegistered(documentId, subject, documentType);
    }

    function revokeLegalDocument(uint256 documentId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.General) {
        LegalDocument storage document = legalDocuments[documentId];
        if (!document.active) revert InvalidState();

        document.active = false;
        emit LegalDocumentRevoked(documentId, msg.sender);
    }
}

contract Awards is ArmyDocumentAccess, ERC721 {
    struct Award {
        address recipient;
        bytes32 awardType;
        bytes32 dataHash;
        string uri;
        address nominatedBy;
        address approvedBy;
        bool approved;
    }

    uint256 private _nextAwardId = 1;
    mapping(uint256 awardId => Award) public awards;

    event AwardNominated(uint256 indexed awardId, address indexed recipient, bytes32 indexed awardType);
    event AwardApproved(uint256 indexed awardId, address indexed approvedBy);

    constructor(UkrainianArmyRanks army_, address initialOwner)
        ArmyDocumentAccess(army_, initialOwner)
        ERC721("Ukrainian Army Award", "UAAWD")
    {}

    function nominateAward(
        address recipient,
        bytes32 awardType,
        bytes32 dataHash,
        string calldata uri
    ) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Lieutenant) returns (uint256 awardId) {
        if (recipient == address(0)) revert ZeroAddress();
        if (army.highestRankOf(recipient) == UkrainianArmyRanks.Rank.Unset) revert ArmyRankHolderRequired();

        awardId = _nextAwardId++;
        awards[awardId] = Award({
            recipient: recipient,
            awardType: awardType,
            dataHash: dataHash,
            uri: uri,
            nominatedBy: msg.sender,
            approvedBy: address(0),
            approved: false
        });

        emit AwardNominated(awardId, recipient, awardType);
    }

    function approveAward(uint256 awardId) external onlyRankAtLeast(UkrainianArmyRanks.Rank.Captain) {
        Award storage award = awards[awardId];
        if (award.approved || award.recipient == address(0)) revert InvalidState();

        award.approved = true;
        award.approvedBy = msg.sender;
        _safeMint(award.recipient, awardId);

        emit AwardApproved(awardId, msg.sender);
    }

    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);
        return awards[tokenId].uri;
    }

    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address previousOwner)
    {
        previousOwner = _ownerOf(tokenId);
        if (previousOwner != address(0) && to != address(0)) revert InvalidState();
        return super._update(to, tokenId, auth);
    }
}
