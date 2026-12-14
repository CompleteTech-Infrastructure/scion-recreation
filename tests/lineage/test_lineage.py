"""Fictional explicit-edit lineage examples; not an index or product test.

Run: python3 -m unittest discover -s tests/lineage -p 'test_*.py' -v
Each expected state is written independently, rather than derived by the runner.
The inputs use unique lines so the examples do not choose an LCS tie policy.
"""
import unittest


# A line is (text, first changeset owning that exact line).
STEPS = (
    ("A", 0, 0, ("north\n", "south\n"),
     (("north\n", "A"), ("south\n", "A"))),
    ("B", 1, 0, ("middle\n",),
     (("north\n", "A"), ("middle\n", "B"), ("south\n", "A"))),
    ("C", 0, 1, ("east\n",),
     (("east\n", "C"), ("middle\n", "B"), ("south\n", "A"))),
    ("D", 1, 1, (), (("east\n", "C"), ("south\n", "A"))),
    ("E", 1, 1, ("south",), (("east\n", "C"), ("south", "E"))),
    ("F", 0, 2, (), ()),
    ("G", 0, 0, ("north\n",), (("north\n", "G"),)),
)


def apply_edit(previous, owner, start, delete_count, inserted):
    """Apply a known edit; unchanged lines keep their earlier ownership."""
    if start < 0 or delete_count < 0 or start + delete_count > len(previous):
        raise ValueError("edit outside previous state")
    return previous[:start] + tuple((line, owner) for line in inserted) + previous[start + delete_count:]


class FictionalLineage(unittest.TestCase):
    def test_explicit_edit_history(self):
        state = ()
        for owner, start, count, inserted, expected in STEPS:
            with self.subTest(changeset=owner):
                state = apply_edit(state, owner, start, count, inserted)
                self.assertEqual(state, expected)

    def test_invalid_edit_does_not_produce_state(self):
        for start, count in ((-1, 0), (0, -1), (2, 0), (1, 1)):
            with self.subTest(start=start, count=count), self.assertRaises(ValueError):
                apply_edit((("line\n", "A"),), "B", start, count, ())


if __name__ == "__main__":
    unittest.main()
