// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title OrgRegistry: the organisations allowed to write to the Karna ledger.
/// @notice Founding orgs (NLDC, RLDC-WR, RLDC-SR, CERT-In) are admins. New non-vendor orgs are added by
///         any admin; a vendor key needs approvals from two distinct admins. Hashes and metadata only,
///         never PII. Tamper-evident, permissioned; no cryptocurrency.
contract OrgRegistry {
    enum Role { NONE, NLDC, RLDC, SLDC, CERTIN, VENDOR }

    struct Org {
        bytes32 code;      // e.g. "NLDC", "RLDC-WR", "CERT-IN", "VENDOR-SIEMENS"
        Role role;
        bool active;
        bool admin;
    }

    mapping(address => Org) private _orgs;
    address[] private _members;
    mapping(address => mapping(address => bool)) public vendorApprovals; // candidate => admin => approved
    mapping(address => uint8) public vendorApprovalCount;
    mapping(address => bytes32) public pendingVendorCode;

    uint8 public constant VENDOR_APPROVALS = 2;

    event OrgRegistered(address indexed account, bytes32 indexed code, Role role, bool admin);
    event OrgDeactivated(address indexed account, bytes32 indexed code);
    event VendorProposed(address indexed account, bytes32 indexed code, address indexed by);
    event VendorApproved(address indexed account, address indexed by, uint8 approvals);

    error NotAdmin();
    error AlreadyRegistered();
    error BadRole();
    error AlreadyApproved();
    error UnknownCandidate();
    error LengthMismatch();

    modifier onlyAdmin() {
        if (!(_orgs[msg.sender].admin && _orgs[msg.sender].active)) revert NotAdmin();
        _;
    }

    constructor(address[] memory founders, bytes32[] memory codes, Role[] memory roles) {
        if (founders.length != codes.length || codes.length != roles.length) revert LengthMismatch();
        for (uint256 i = 0; i < founders.length; i++) {
            if (roles[i] == Role.NONE || roles[i] == Role.VENDOR) revert BadRole();
            _add(founders[i], codes[i], roles[i], true);
        }
    }

    function _add(address a, bytes32 code, Role role, bool admin) internal {
        if (_orgs[a].role != Role.NONE) revert AlreadyRegistered();
        _orgs[a] = Org(code, role, true, admin);
        _members.push(a);
        emit OrgRegistered(a, code, role, admin);
    }

    /// Register a grid/CERT-In organisation (not a vendor).
    function registerOrg(address account, bytes32 code, Role role) external onlyAdmin {
        if (role == Role.NONE || role == Role.VENDOR) revert BadRole();
        _add(account, code, role, false);
    }

    /// First admin approval for a vendor key.
    function proposeVendor(address account, bytes32 code) external onlyAdmin {
        if (_orgs[account].role != Role.NONE) revert AlreadyRegistered();
        if (pendingVendorCode[account] != bytes32(0)) revert AlreadyApproved();
        pendingVendorCode[account] = code;
        emit VendorProposed(account, code, msg.sender);
        _approve(account);
    }

    /// Further admin approvals; the vendor becomes active at VENDOR_APPROVALS distinct approvals.
    function approveVendor(address account) external onlyAdmin {
        if (pendingVendorCode[account] == bytes32(0)) revert UnknownCandidate();
        _approve(account);
    }

    function _approve(address account) internal {
        if (vendorApprovals[account][msg.sender]) revert AlreadyApproved();
        vendorApprovals[account][msg.sender] = true;
        uint8 n = ++vendorApprovalCount[account];
        emit VendorApproved(account, msg.sender, n);
        if (n >= VENDOR_APPROVALS) {
            bytes32 code = pendingVendorCode[account];
            delete pendingVendorCode[account];
            _add(account, code, Role.VENDOR, false);
        }
    }

    function deactivate(address account) external onlyAdmin {
        Org storage o = _orgs[account];
        if (o.role == Role.NONE) revert UnknownCandidate();
        o.active = false;
        emit OrgDeactivated(account, o.code);
    }

    function orgOf(address a) external view returns (Org memory) { return _orgs[a]; }
    function isActive(address a) public view returns (bool) { return _orgs[a].active; }
    function roleOf(address a) public view returns (Role) { return _orgs[a].active ? _orgs[a].role : Role.NONE; }
    function isOperator(address a) public view returns (bool) {
        Role r = roleOf(a);
        return r != Role.NONE && r != Role.VENDOR;
    }
    function members() external view returns (address[] memory) { return _members; }
}

/// Shared modifiers for contracts that check membership in the registry.
abstract contract OrgGuarded {
    OrgRegistry public immutable registry;

    error NotOperator();
    error NotVendor();

    constructor(OrgRegistry r) { registry = r; }

    modifier onlyOperator() {
        if (!registry.isOperator(msg.sender)) revert NotOperator();
        _;
    }

    modifier onlyVendor() {
        if (registry.roleOf(msg.sender) != OrgRegistry.Role.VENDOR) revert NotVendor();
        _;
    }
}
