#!/usr/bin/env python3
"""Read-only review of a detached canonical network evidence export. No actuator."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys


ARCHIVE_SHA = "c0136db5aa59e51094322e7ed10fe624327a5b0b9abc85345ab376b66da5617d"
PROTECTED_GENERATION = "q-554881a7efb0"
DEFAULT = "10.204.0.0/24"
MAX_BYTES = 16 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
GEN = re.compile(r"q-[0-9a-f]{12}\Z")
TOKEN = re.compile(r"[a-z0-9][a-z0-9-]{0,127}\Z")
EVIDENCE = {"exact-original-ack", "canonical-default", "no-project-owner-labels",
            "recognized-labels-no-exact-receipt"}
REFERENCE_KINDS = {"container", "pod", "unit", "owner", "recovery", "external", "shared"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def count(value):
    return type(value) is int and value >= 0


def parse(raw):
    def pairs(items):
        obj = dict(items)
        require(len(obj) == len(items), "duplicate JSON key")
        return obj

    def invalid(_value):
        raise ValueError("non-finite JSON value")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def read_export(path):
    # No discovery or following file references from input JSON. Do not block on FIFOs.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        first = os.fstat(handle.fileno())
        require(stat.S_ISREG(first.st_mode) and 0 < first.st_size <= MAX_BYTES,
                "evidence must be a bounded regular file")
        raw = handle.read(MAX_BYTES + 1)
        last = os.fstat(handle.fileno())
        require(len(raw) == first.st_size == last.st_size and
                (first.st_mtime_ns, first.st_ctime_ns) == (last.st_mtime_ns, last.st_ctime_ns),
                "evidence changed during read")
        return raw


def check_row(row):
    require(isinstance(row, dict) and all(digest(row.get(k)) for k in
            ("nativeID", "nameSha256", "ownerLabelSha256", "nativeInspectProjectionSha256")),
            "invalid inventory identity")
    owner = row.get("ownerGeneration")
    require(owner is None or isinstance(owner, str) and GEN.fullmatch(owner), "invalid owner generation")
    require(row.get("ownerEvidence") in EVIDENCE and row.get("scope") in
            {"canonical-default", "target-original", "non-target-pool"}, "unknown inventory row kind")
    require(all(k in row and (row[k] is None or digest(row[k])) for k in
                ("configSha256", "originalAckSha256")), "invalid inventory receipt or config digest")
    cidrs = row.get("cidrs")
    require(isinstance(cidrs, list) and all(isinstance(s, str) for s in cidrs), "invalid CIDR list")
    parsed = [ipaddress.IPv4Network(s) for s in cidrs]
    require(all(str(n) == s for n, s in zip(parsed, cidrs)) and len(set(parsed)) == len(cidrs),
            "noncanonical or duplicate CIDR")
    states = row.get("byContainerState")
    require(all(count(row.get(k)) for k in ("allStateMembership", "running", "reportedEndpoints"))
            and isinstance(states, dict) and all(TOKEN.fullmatch(k) and count(n) for k, n in states.items())
            and sum(states.values()) == row["allStateMembership"]
            and states.get("running", 0) == row["running"], "inconsistent all-state memberships")


def join_receipt(row, supplied):
    """Compare exact receipt bytes against the observation; not an authentication step."""
    require(isinstance(supplied, dict) and set(supplied) == {"generation", "member", "logical",
            "intentJson", "ackJson"} and all(isinstance(v, str) for v in supplied.values()),
            "malformed supplied receipt")
    generation, member, logical = (supplied[k] for k in ("generation", "member", "logical"))
    require(GEN.fullmatch(generation) and generation == row.get("ownerGeneration")
            and TOKEN.fullmatch(member) and member.startswith(generation + "-") and member.endswith("-v2")
            and TOKEN.fullmatch(logical), "receipt generation/member mismatch")
    name = f"p0v3-live-{member}-{logical}"
    intent_raw, ack_raw = (supplied[k].encode("utf-8") for k in ("intentJson", "ackJson"))
    require(0 < len(intent_raw) <= 8192 and 0 < len(ack_raw) <= 8192, "invalid receipt size")
    require(sha(ack_raw) == row["originalAckSha256"] and sha(name.encode()) == row["nameSha256"],
            "original ACK hash or network name mismatch")
    intent, ack = parse(intent_raw), parse(ack_raw)
    require(isinstance(intent, dict) and set(intent) - {"schemaVersion", "member", "fingerprint", "kind",
            "resource", "sourceSha256"} == set() and type(intent.get("schemaVersion", 1)) is int
            and intent.get("schemaVersion", 1) == 1 and intent.get("member") == member
            and intent.get("kind") == "network" and intent.get("resource") == name
            and intent.get("sourceSha256") is None and digest(intent.get("fingerprint")),
            "original create intent is not the selected network")
    require(isinstance(ack, dict) and set(ack) - {"schemaVersion", "intentSha256", "observedId",
            "observedLabelsSha256"} == set() and type(ack.get("schemaVersion", 1)) is int
            and ack.get("schemaVersion", 1) == 1 and ack.get("intentSha256") == sha(intent_raw)
            and ack.get("observedId") == row["nativeID"], "original intent digest or native ID mismatch")
    labels = {"io.p0v3.private-deployment": member, "io.p0v3.runtime-fingerprint": intent["fingerprint"]}
    label_hash = sha(json.dumps(labels, separators=(",", ":"), sort_keys=True).encode())
    require(ack.get("observedLabelsSha256") == row["ownerLabelSha256"] == label_hash,
            "original owner labels mismatch")
    return member


def review(inventory_bytes, additions_bytes=None):
    inventory = parse(inventory_bytes)
    inventory_sha = sha(inventory_bytes)
    require(isinstance(inventory, dict) and inventory.get("store") == "CANONICAL_V2"
            and inventory.get("backend") == "netavark" and inventory.get("initialNetworkNamespaceOnly") is True,
            "expected detached canonical initial-plane Netavark observation")
    observed = inventory.get("observedAt")
    require(isinstance(observed, str) and 0 < len(observed) <= 64
            and datetime.fromisoformat(observed).utcoffset() is not None, "missing zoned observation time")
    rows = inventory.get("redactedNetworkRows")
    require(isinstance(rows, list) and 0 < len(rows) <= 65536
            and type(inventory.get("configuredNetworkRows")) is int
            and inventory["configuredNetworkRows"] == len(rows), "inventory row count mismatch")
    for row in rows:
        check_row(row)
    by_id = {row["nativeID"]: row for row in rows}
    by_name = {row["nameSha256"]: row for row in rows}
    require(len(by_id) == len(rows) == len(by_name), "duplicate native ID or name digest")

    receipts = {}
    references = defaultdict(set)
    unknown_references = 0
    if additions_bytes is not None:
        extra = parse(additions_bytes)
        require(isinstance(extra, dict) and set(extra) == {"schemaVersion", "inventorySha256", "receipts", "references"}
                and type(extra["schemaVersion"]) is int and extra["schemaVersion"] == 1
                and extra["inventorySha256"] == inventory_sha, "unrecognized evidence supplement or wrong inventory digest")
        receipts = extra["receipts"]
        require(isinstance(receipts, dict) and all(k in by_id for k in receipts), "unjoined supplemental receipt ID")
        require(isinstance(extra["references"], list), "invalid reference rows")
        for ref in extra["references"]:
            require(isinstance(ref, dict) and set(ref) == {"kind", "nameSha256", "nativeID"}
                    and ref["kind"] in REFERENCE_KINDS
                    and all(v is None or digest(v) for v in (ref["nameSha256"], ref["nativeID"]))
                    and (ref["nameSha256"] is not None or ref["nativeID"] is not None), "invalid reference identity")
            name_row, id_row = by_name.get(ref["nameSha256"]), by_id.get(ref["nativeID"])
            if name_row is None and id_row is None:
                unknown_references += 1
            for row in (name_row, id_row):
                if row is not None:
                    references[row["nativeID"]].add(ref["kind"] + "-reference")
                    if ref["nameSha256"] is not None and ref["nativeID"] is not None and name_row is not id_row:
                        references[row["nativeID"]].add("reference-name-id-conflict")

    historical = inventory_sha == ARCHIVE_SHA
    archived_pilot = {}
    if historical:
        # The frozen export carries exact evidence for this one unit source. Do not
        # treat missing per-network references elsewhere in this export as zero.
        pilot = inventory["forgejoWebClosureDryRun"]
        row = by_id[pilot["nativeID"]]
        require(sha(pilot["exactName"].encode()) == row["nameSha256"]
                and pilot["existingReceiptPins"]["networkResult"] == row["originalAckSha256"]
                and pilot["configCustody"]["sha256"] == row["configSha256"]
                and pilot["cidrs"] == row["cidrs"] and pilot["networkSourceReferenceCount"] > 0,
                "archived pilot identity mismatch")
        references[row["nativeID"]].add("unit-reference")
        archived_pilot[row["nativeID"]] = pilot["networkSourceUnit"]

    result = []
    for row in rows:
        nid = row["nativeID"]
        blockers = set(references[nid])
        gaps = {"no-authenticated-permanent-retirement-certificate", "external-dependency-closure-not-established"}
        preserve = set()
        if row["scope"] == "target-original" or row.get("ownerGeneration") == PROTECTED_GENERATION:
            preserve.add("retained-q554-network")
        if row["scope"] == "canonical-default" or DEFAULT in row["cidrs"]:
            preserve.add("canonical-default-network")
        if row["allStateMembership"]:
            blockers.add("container-membership-including-nonrunning")
        if row["reportedEndpoints"]:
            blockers.add("reported-endpoint")
        if row["configSha256"] is None:
            gaps.add("no-exact-config-digest")
        if not row["originalAckSha256"] or row["ownerEvidence"] != "exact-original-ack":
            gaps.add("no-exact-original-create-ack")
            receipt = "missing-or-unjoined"
        else:
            receipt = "archived-hash-join" if historical else "reported-hash-only"
            if not historical:
                gaps.add("original-receipt-provenance-unverified")
        member = None
        if nid in receipts:
            try:
                require(row["ownerEvidence"] == "exact-original-ack", "inventory did not join original ACK")
                member = join_receipt(row, receipts[nid])
                receipt = "exact-bytes-join" if historical else "supplied-bytes-join-untrusted"
            except (ValueError, RecursionError):
                blockers.add("supplied-receipt-mismatch")
                receipt = "mismatch"
        result.append({"nativeID": nid, "nameSha256": row["nameSha256"], "cidrs": row["cidrs"],
                       "generation": row.get("ownerGeneration"), "receiptMember": member, "receipt": receipt,
                       "configSha256": row["configSha256"], "membershipByState": row["byContainerState"],
                       "reportedEndpoints": row["reportedEndpoints"], "archivedUnitReference": archived_pilot.get(nid),
                       "status": "preserved" if preserve else "blocked" if blockers else "unknown",
                       "reasons": sorted(preserve | blockers | gaps)})
    totals = Counter(row["status"] for row in result)
    return {"schemaVersion": 1, "purpose": "read-only-retirement-review", "inventorySha256": inventory_sha,
            "observationTime": observed, "provenance": "pinned-historical-export" if historical else "caller-supplied-export",
            "currentHostStateVerified": False, "unmatchedSupplementalReferences": unknown_references,
            "counts": {k: totals[k] for k in ("preserved", "blocked", "unknown", "eligible")},
            "allocationCredit": 0, "deletionAuthorized": False,
            "instruction": "Retain all rows. A separately authenticated permanent retirement certificate, dependency closure and fresh checks under lock are required for any exact operation.",
            "networks": result}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--inventory", required=True, help="detached canonical redactedNetworkRows JSON export")
    cli.add_argument("--evidence", help="optional detached supplemental receipt/reference JSON (never authority)")
    args = cli.parse_args()
    try:
        report = review(read_export(args.inventory), read_export(args.evidence) if args.evidence else None)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        # Do not print paths, raw evidence, or receipt payloads on a failed parse.
        print(f"Retirement review refused ({type(exc).__name__}); retain all networks.", file=sys.stderr)
        return 1
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
