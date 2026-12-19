// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {OrgRegistry, OrgGuarded} from "./OrgRegistry.sol";

/// @title AuditAnchor: contiguous, append-only checkpoints of Karna's hash-chained audit log.
/// @notice Each anchor covers audit rows [fromSeq, toSeq] of one log. `headHash` is the chain hash of row
///         toSeq, `rowsRoot` the Merkle root of the row hashes in the range (lets a verifier name the first
///         diverging row), `sigHash` the SHA-256 of the Ed25519 checkpoint signature. Ranges must follow
///         each other exactly, so re-anchoring an old range reverts (tamper demo T3). Other orgs `attest`
///         after recomputing the head from their own copy.
contract AuditAnchor is OrgGuarded {
    struct Anchor {
        bytes32 logId;
        uint64 fromSeq;
        uint64 toSeq;
        bytes32 headHash;
        bytes32 rowsRoot;
        bytes32 sigHash;
        address org;
        uint64 anchoredAt;
        uint8 attestations;
        uint8 disputes;
    }

    Anchor[] private _anchors;
    mapping(bytes32 => uint64) public lastSeq;            // logId => last anchored seq
    mapping(bytes32 => uint256[]) private _byLog;          // logId => anchor ids in order
    mapping(uint256 => mapping(address => bool)) public attestedBy;

    event Anchored(uint256 indexed id, bytes32 indexed logId, uint64 fromSeq, uint64 toSeq, bytes32 headHash,
                   bytes32 rowsRoot, address indexed org);
    event Attested(uint256 indexed id, address indexed org, uint8 attestations);
    event Disputed(uint256 indexed id, address indexed org, bytes32 observedHead);

    error NotContiguous(uint64 expectedFrom, uint64 gotFrom);
    error EmptyRange();
    error UnknownAnchor();
    error SelfAttest();
    error AlreadyAttested();
    error ZeroHash();

    constructor(OrgRegistry r) OrgGuarded(r) {}

    function anchor(bytes32 logId, uint64 fromSeq, uint64 toSeq, bytes32 headHash, bytes32 rowsRoot,
                    bytes32 sigHash) external onlyOperator returns (uint256 id) {
        if (toSeq < fromSeq) revert EmptyRange();
        if (headHash == bytes32(0) || rowsRoot == bytes32(0)) revert ZeroHash();
        uint64 expected = lastSeq[logId] + 1;
        if (fromSeq != expected) revert NotContiguous(expected, fromSeq);
        id = _anchors.length;
        _anchors.push(Anchor(logId, fromSeq, toSeq, headHash, rowsRoot, sigHash, msg.sender, uint64(block.timestamp), 0, 0));
        _byLog[logId].push(id);
        lastSeq[logId] = toSeq;
        emit Anchored(id, logId, fromSeq, toSeq, headHash, rowsRoot, msg.sender);
    }

    /// Another org confirms (or disputes) an anchor after recomputing the head from its own copy.
    function attest(uint256 id, bytes32 observedHead) external onlyOperator {
        if (id >= _anchors.length) revert UnknownAnchor();
        Anchor storage a = _anchors[id];
        if (a.org == msg.sender) revert SelfAttest();
        if (attestedBy[id][msg.sender]) revert AlreadyAttested();
        attestedBy[id][msg.sender] = true;
        if (observedHead == a.headHash) {
            a.attestations += 1;
            emit Attested(id, msg.sender, a.attestations);
        } else {
            a.disputes += 1;
            emit Disputed(id, msg.sender, observedHead);
        }
    }

    function count() external view returns (uint256) { return _anchors.length; }

    function get(uint256 id) external view returns (Anchor memory) {
        if (id >= _anchors.length) revert UnknownAnchor();
        return _anchors[id];
    }

    function countFor(bytes32 logId) external view returns (uint256) { return _byLog[logId].length; }

    /// Anchor id covering `seq` in `logId` (binary search over contiguous ranges). found=false if not anchored.
    function anchorFor(bytes32 logId, uint64 seq) external view returns (bool found, uint256 id) {
        uint256[] storage ids = _byLog[logId];
        if (ids.length == 0 || seq == 0 || seq > lastSeq[logId]) return (false, 0);
        uint256 lo = 0;
        uint256 hi = ids.length - 1;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_anchors[ids[mid]].toSeq < seq) lo = mid + 1; else hi = mid;
        }
        return (true, ids[lo]);
    }
}
