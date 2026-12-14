"""Fictional graph fixture: deterministic identity without resolving a merge.

This is a test-only ordering contract, not an implementation of the frozen
virtual-base policy, rename detection, or file conflict resolution.
"""

from itertools import permutations
import unittest


def ordered_candidates(candidates):
    """Keep each base/path/content observation; reject duplicate identities."""
    by_identity = {}
    for base, source, destination, content in candidates:
        identity = (base, source, destination)
        if identity in by_identity:
            raise ValueError("duplicate candidate identity")
        by_identity[identity] = content
    return tuple((key, by_identity[key]) for key in sorted(by_identity))


def ancestors(graph, node):
    seen = set()
    pending = [node]
    while pending:
        current = pending.pop()
        if current not in seen:
            seen.add(current)
            pending.extend(graph[current])
    return seen


def fictional_bases(graph, left, right):
    common = ancestors(graph, left) & ancestors(graph, right)
    return tuple(sorted(base for base in common if not any(
        base != other and base in ancestors(graph, other) for other in common
    )))


class VirtualBaseRenameFixture(unittest.TestCase):
    def test_permutations_preserve_base_and_rename_content(self):
        # Two incomparable fictional bases and competing destinations. Same
        # bytes on one base do not make distinct observations interchangeable.
        # A criss-cross shape: both tips descend from the two incomparable
        # bases, which themselves share a root.
        graph = {
            "root": (), "base-a": ("root",), "base-b": ("root",),
            "left": ("base-a", "base-b"),
            "right": ("base-b", "base-a"),
        }
        self.assertEqual(fictional_bases(graph, "left", "right"),
                         ("base-a", "base-b"))
        self.assertNotIn("base-a", ancestors(graph, "base-b"))
        self.assertNotIn("base-b", ancestors(graph, "base-a"))
        observations = (
            ("base-a", "old", "new", b"one"),
            ("base-b", "old", "new", b"two\x00"),
            ("base-b", "old", "other", b"two\x00"),
        )
        expected = (
            (("base-a", "old", "new"), b"one"),
            (("base-b", "old", "new"), b"two\x00"),
            (("base-b", "old", "other"), b"two\x00"),
        )
        for order in permutations(observations):
            self.assertEqual(ordered_candidates(order), expected)

    def test_duplicate_identity_cannot_overwrite_content(self):
        first = ("base-a", "old", "new", b"first")
        second = ("base-a", "old", "new", b"second")
        for order in permutations((first, second)):
            with self.assertRaises(ValueError):
                ordered_candidates(order)


if __name__ == "__main__":
    unittest.main()
