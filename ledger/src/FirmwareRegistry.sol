// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {OrgRegistry, OrgGuarded} from "./OrgRegistry.sol";

/// @title FirmwareRegistry: vendor-published firmware hashes with SBOM/VEX hashes, and revocation.
/// @notice Installs are gated on `isTrusted` (cyber service firmware install gate). A swapped
///         hash in an off-chain database is simply not trusted here (tamper demo T2).
contract FirmwareRegistry is OrgGuarded {
    struct Firmware {
        address vendor;
        string model;
        string version;
        bytes32 sbomHash;
        bytes32 vexHash;
        uint64 publishedAt;
        bool revoked;
        uint64 revokedAt;
        string revokeReason;
    }

    mapping(bytes32 => Firmware) private _fw;
    bytes32[] private _all;

    event Published(bytes32 indexed sha256, address indexed vendor, string model, string version, bytes32 sbomHash,
                    bytes32 vexHash);
    event Revoked(bytes32 indexed sha256, address indexed by, string reason);

    error AlreadyPublished();
    error UnknownFirmware();
    error NotAllowed();
    error AlreadyRevoked();
    error ZeroHash();

    constructor(OrgRegistry r) OrgGuarded(r) {}

    function publish(bytes32 sha256_, string calldata model, string calldata version, bytes32 sbomHash,
                     bytes32 vexHash) external onlyVendor {
        if (sha256_ == bytes32(0)) revert ZeroHash();
        if (_fw[sha256_].vendor != address(0)) revert AlreadyPublished();
        _fw[sha256_] = Firmware(msg.sender, model, version, sbomHash, vexHash, uint64(block.timestamp), false, 0, "");
        _all.push(sha256_);
        emit Published(sha256_, msg.sender, model, version, sbomHash, vexHash);
    }

    /// The publishing vendor or a CERT-In / NLDC org can revoke.
    function revoke(bytes32 sha256_, string calldata reason) external {
        Firmware storage f = _fw[sha256_];
        if (f.vendor == address(0)) revert UnknownFirmware();
        if (f.revoked) revert AlreadyRevoked();
        OrgRegistry.Role r = registry.roleOf(msg.sender);
        bool ok = msg.sender == f.vendor && r == OrgRegistry.Role.VENDOR;
        ok = ok || r == OrgRegistry.Role.CERTIN || r == OrgRegistry.Role.NLDC;
        if (!ok) revert NotAllowed();
        f.revoked = true;
        f.revokedAt = uint64(block.timestamp);
        f.revokeReason = reason;
        emit Revoked(sha256_, msg.sender, reason);
    }

    /// Trusted = published, not revoked, and the vendor key is still active in the registry.
    function isTrusted(bytes32 sha256_) external view returns (bool) {
        Firmware storage f = _fw[sha256_];
        return f.vendor != address(0) && !f.revoked && registry.isActive(f.vendor);
    }

    function get(bytes32 sha256_) external view returns (Firmware memory) { return _fw[sha256_]; }
    function count() external view returns (uint256) { return _all.length; }
}
