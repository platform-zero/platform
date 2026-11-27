import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("retired_network_review", Path(__file__).with_name("retired-network-review.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


def encode(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class RetirementReviewTest(unittest.TestCase):
    def setUp(self):
        self.generation = "q-78ad263757f6"
        self.member = self.generation + "-forgejo-pg-v2"
        self.logical = "forgejo-web"
        self.name = f"p0v3-live-{self.member}-{self.logical}"
        labels = {"io.p0v3.private-deployment": self.member, "io.p0v3.runtime-fingerprint": "f" * 64}
        label_hash = review.sha(encode(labels))
        intent = encode({"schemaVersion": 1, "kind": "network", "resource": self.name,
                         "member": self.member, "fingerprint": "f" * 64})
        ack = encode({"schemaVersion": 1, "intentSha256": review.sha(intent),
                      "observedId": "a" * 64, "observedLabelsSha256": label_hash})
        self.row = {"nativeID": "a" * 64, "nameSha256": review.sha(self.name.encode()),
                    "scope": "non-target-pool", "cidrs": ["10.203.26.0/24"], "configSha256": "b" * 64,
                    "ownerEvidence": "exact-original-ack", "ownerGeneration": self.generation,
                    "nativeInspectProjectionSha256": "d" * 64, "ownerLabelSha256": label_hash,
                    "originalAckSha256": review.sha(ack), "reportedEndpoints": 0,
                    "running": 0, "byContainerState": {}, "allStateMembership": 0}
        self.inventory = {"store": "CANONICAL_V2", "backend": "netavark", "initialNetworkNamespaceOnly": True,
                          "configuredNetworkRows": 1, "observedAt": "2026-11-26T07:44:41+11:00",
                          "redactedNetworkRows": [self.row]}
        self.receipt = {"generation": self.generation, "member": self.member, "logical": self.logical,
                        "intentJson": intent.decode(), "ackJson": ack.decode()}

    def report(self, *, refs=None, receipt=False):
        raw = encode(self.inventory)
        extra = encode({"schemaVersion": 1, "inventorySha256": review.sha(raw),
                        "receipts": {self.row["nativeID"]: self.receipt} if receipt else {},
                        "references": refs or []})
        output = review.review(raw, extra)
        self.assertEqual(output["counts"]["eligible"], 0)
        self.assertEqual(output["allocationCredit"], 0)
        self.assertFalse(output["deletionAuthorized"])
        self.assertFalse(output["currentHostStateVerified"])
        return output["networks"][0]

    def test_exact_receipt_still_untrusted_no_certificate(self):
        row = self.report(receipt=True)
        self.assertEqual(row["status"], "unknown")
        self.assertEqual(row["receipt"], "supplied-bytes-join-untrusted")
        self.assertEqual(row["receiptMember"], self.member)
        self.assertIn("no-authenticated-permanent-retirement-certificate", row["reasons"])

    def test_missing_ack_is_not_retirement_evidence(self):
        self.row.update(originalAckSha256=None, ownerEvidence="recognized-labels-no-exact-receipt")
        row = self.report()
        self.assertEqual(row["status"], "unknown")
        self.assertIn("no-exact-original-create-ack", row["reasons"])
        self.assertEqual(self.report(receipt=True)["status"], "blocked")

    def test_stopped_container_blocks_even_with_exact_ack_and_no_endpoint(self):
        self.row.update(byContainerState={"exited": 2}, allStateMembership=2)
        row = self.report(receipt=True)
        self.assertEqual(row["status"], "blocked")
        self.assertIn("container-membership-including-nonrunning", row["reasons"])

    def test_unit_and_shared_references_block_without_a_running_endpoint(self):
        for kind in ("unit", "shared", "recovery", "external"):
            with self.subTest(kind=kind):
                row = self.report(refs=[{"kind": kind, "nativeID": None, "nameSha256": self.row["nameSha256"]}],
                                  receipt=True)
                self.assertEqual(row["status"], "blocked")
                self.assertIn(kind + "-reference", row["reasons"])

    def test_recreated_same_name_foreign_id_cannot_borrow_original_ack(self):
        self.row["nativeID"] = "1" * 64
        row = self.report(receipt=True)
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["receipt"], "mismatch")
        row = self.report(refs=[{"kind": "unit", "nativeID": "a" * 64, "nameSha256": self.row["nameSha256"]}])
        self.assertIn("reference-name-id-conflict", row["reasons"])

    def test_ack_raw_bytes_intent_and_generation_are_all_bound(self):
        for key, other in (("ackJson", self.receipt["ackJson"] + "\n"),
                           ("intentJson", self.receipt["intentJson"] + "\n"),
                           ("generation", "q-aaaaaaaaaaaa"), ("member", self.member + "-other")):
            with self.subTest(key=key):
                previous = self.receipt[key]
                self.receipt[key] = other
                self.assertEqual(self.report(receipt=True)["receipt"], "mismatch")
                self.receipt[key] = previous

    def test_preserve_target_even_when_claimed_retired_or_unused(self):
        self.row["ownerGeneration"] = review.PROTECTED_GENERATION
        self.assertEqual(self.report()["status"], "preserved")
        raw = encode(self.inventory)
        forged = {"schemaVersion": 1, "inventorySha256": review.sha(raw), "receipts": {}, "references": [],
                  "retirementCertificate": {"approved": True, "eligible": True}}
        with self.assertRaises(ValueError):
            review.review(raw, encode(forged))

    def test_duplicate_identity_and_mismatched_snapshot_fail(self):
        raw = encode(self.inventory)
        with self.assertRaises(ValueError):
            review.review(raw, encode({"schemaVersion": 1, "inventorySha256": "1" * 64,
                                       "receipts": {}, "references": []}))
        self.inventory["redactedNetworkRows"].append(copy.copy(self.row))
        self.inventory["configuredNetworkRows"] = 2
        with self.assertRaises(ValueError):
            review.review(encode(self.inventory))

    def test_read_export_will_not_follow_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            real = Path(d) / "detached.json"
            real.write_bytes(encode(self.inventory))
            self.assertEqual(review.read_export(real), encode(self.inventory))
            link = Path(d) / "link.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                review.read_export(link)


if __name__ == "__main__":
    unittest.main()
