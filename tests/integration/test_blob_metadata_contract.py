"""Offline observations of the existing Filesystem.Put metadata contract.

These fictional transcripts contain no blobs and do not call an adapter. They
illustrate a portable assertion for future adapter harnesses; they do not prove
storage, immutability, durability, or real-cloud conformance.
"""
import unittest
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Observation:
    operation: str
    blob_id: str
    payload_bytes: int
    reused: bool


def assert_immutable_puts(test, observations, blob_id, payload_bytes):
    """Check metadata from a fresh put and an identical replay in order.

    The caller is responsible for providing observations from an isolated empty
    store and for verifying actual stored content separately. Reuse is not a
    proof that bytes stayed immutable.
    """
    test.assertEqual(len(observations), 2)
    for observed, reused in zip(observations, (False, True)):
        test.assertEqual(observed.operation, "put")
        test.assertEqual(observed.blob_id, blob_id)
        test.assertEqual(observed.payload_bytes, payload_bytes)
        test.assertIs(observed.reused, reused)


class BlobMetadataContractTest(unittest.TestCase):
    def setUp(self):
        # Opaque fictional identifiers and lengths only; never stored bytes.
        self.expected_id = "fictional-blob-a"
        self.length = 7
        self.fresh = Observation("put", self.expected_id, self.length, False)
        self.replay = Observation("put", self.expected_id, self.length, True)

    def test_same_contract_for_independent_fictional_local_observations(self):
        observations = {
            "local-one": [self.fresh, self.replay],
            "local-two": [replace(self.fresh), replace(self.replay)],
        }
        for name, transcript in observations.items():
            with self.subTest(adapter=name):
                assert_immutable_puts(self, transcript, self.expected_id, self.length)

    def test_rejects_incomplete_or_inconsistent_observations(self):
        bad = [
            [], [self.fresh], [self.fresh, self.replay, self.replay],
            [self.replay, self.fresh],
            [replace(self.fresh, operation="open"), self.replay],
            [self.fresh, replace(self.replay, blob_id="fictional-blob-b")],
            [self.fresh, replace(self.replay, payload_bytes=8)],
            [self.fresh, replace(self.replay, reused=False)],
            [self.fresh, replace(self.replay, reused=1)],
        ]
        for transcript in bad:
            with self.subTest(transcript=transcript):
                with self.assertRaises(AssertionError):
                    assert_immutable_puts(self, transcript, self.expected_id, self.length)


if __name__ == "__main__":
    unittest.main()
