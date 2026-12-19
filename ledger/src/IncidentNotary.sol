// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {OrgRegistry, OrgGuarded} from "./OrgRegistry.sol";

/// @title IncidentNotary: CERT-In report hashes and evidence Merkle roots (no report content, no PII).
/// @notice Also used for evidence batches such as ANPR plate images (ITS-8): the batch id is the report id,
///         the manifest hash the report hash and the image-hash Merkle root the evidence root.
contract IncidentNotary is OrgGuarded {
    struct Record {
        bytes32 reportHash;
        bytes32[] evidenceRoots;
        uint64 detectedAt;
        uint64 notarisedAt;
        address org;
    }

    mapping(bytes32 => Record) private _records;
    bytes32[] private _ids;

    event Notarised(bytes32 indexed reportId, bytes32 reportHash, bytes32 evidenceRoot, uint64 detectedAt,
                    address indexed org);
    event EvidenceAdded(bytes32 indexed reportId, bytes32 evidenceRoot, uint256 index, address indexed org);

    error AlreadyNotarised();
    error UnknownReport();
    error NotAllowed();
    error ZeroHash();

    constructor(OrgRegistry r) OrgGuarded(r) {}

    function notarise(bytes32 reportId, bytes32 reportHash, bytes32 evidenceRoot, uint64 detectedAt)
        external onlyOperator
    {
        if (reportId == bytes32(0) || reportHash == bytes32(0)) revert ZeroHash();
        Record storage r = _records[reportId];
        if (r.org != address(0)) revert AlreadyNotarised();
        r.reportHash = reportHash;
        r.detectedAt = detectedAt;
        r.notarisedAt = uint64(block.timestamp);
        r.org = msg.sender;
        if (evidenceRoot != bytes32(0)) r.evidenceRoots.push(evidenceRoot);
        _ids.push(reportId);
        emit Notarised(reportId, reportHash, evidenceRoot, detectedAt, msg.sender);
    }

    /// Append a further evidence root (new evidence collected after the report). Earlier roots never change.
    function addEvidence(bytes32 reportId, bytes32 evidenceRoot) external onlyOperator {
        Record storage r = _records[reportId];
        if (r.org == address(0)) revert UnknownReport();
        if (evidenceRoot == bytes32(0)) revert ZeroHash();
        r.evidenceRoots.push(evidenceRoot);
        emit EvidenceAdded(reportId, evidenceRoot, r.evidenceRoots.length - 1, msg.sender);
    }

    function get(bytes32 reportId) external view returns (Record memory) { return _records[reportId]; }
    function count() external view returns (uint256) { return _ids.length; }
}
