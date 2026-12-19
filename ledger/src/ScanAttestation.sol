// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {OrgRegistry, OrgGuarded} from "./OrgRegistry.sol";

/// @title ScanAttestation: an immutable record that code was scanned (and remediated) before deployment.
/// @notice commit SHA, SBOM hash, scan-results hash and fix-PR hash (module 09). A tampered scan report is
///         detected by recomputing its hash against `resultsHash` (tamper demo T4).
contract ScanAttestation is OrgGuarded {
    struct Scan {
        bytes32 commitSha;     // git SHA-1 left-aligned, or SHA-256
        bytes32 sbomHash;
        bytes32 resultsHash;   // SHA-256 of the canonical SARIF/results document
        bytes32 fixPrHash;     // SHA-256 of the fix PR diff (0 until a fix is recorded)
        uint64 scannedAt;
        uint64 fixedAt;
        address org;
    }

    mapping(bytes32 => Scan) private _scans;
    bytes32[] private _ids;

    event ScanAttested(bytes32 indexed scanId, bytes32 indexed commitSha, bytes32 sbomHash, bytes32 resultsHash,
                       address indexed org);
    event FixRecorded(bytes32 indexed scanId, bytes32 fixPrHash, address indexed org);

    error AlreadyAttested();
    error UnknownScan();
    error FixAlreadyRecorded();
    error ZeroHash();

    constructor(OrgRegistry r) OrgGuarded(r) {}

    function attest(bytes32 scanId, bytes32 commitSha, bytes32 sbomHash, bytes32 resultsHash, bytes32 fixPrHash)
        external onlyOperator
    {
        if (scanId == bytes32(0) || resultsHash == bytes32(0) || commitSha == bytes32(0)) revert ZeroHash();
        if (_scans[scanId].org != address(0)) revert AlreadyAttested();
        _scans[scanId] = Scan(commitSha, sbomHash, resultsHash, fixPrHash, uint64(block.timestamp),
                              fixPrHash == bytes32(0) ? 0 : uint64(block.timestamp), msg.sender);
        _ids.push(scanId);
        emit ScanAttested(scanId, commitSha, sbomHash, resultsHash, msg.sender);
        if (fixPrHash != bytes32(0)) emit FixRecorded(scanId, fixPrHash, msg.sender);
    }

    function recordFix(bytes32 scanId, bytes32 fixPrHash) external onlyOperator {
        Scan storage s = _scans[scanId];
        if (s.org == address(0)) revert UnknownScan();
        if (s.fixPrHash != bytes32(0)) revert FixAlreadyRecorded();
        if (fixPrHash == bytes32(0)) revert ZeroHash();
        s.fixPrHash = fixPrHash;
        s.fixedAt = uint64(block.timestamp);
        emit FixRecorded(scanId, fixPrHash, msg.sender);
    }

    function get(bytes32 scanId) external view returns (Scan memory) { return _scans[scanId]; }
    function count() external view returns (uint256) { return _ids.length; }
}
