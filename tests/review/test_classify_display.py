import unittest

from classify_display import classify


class DisplayClassificationTests(unittest.TestCase):
    def test_explicit_fictional_categories(self):
        self.assertEqual(classify(["display-title", "display-spacing"]), "explicitly-classifiable")

    def test_sensitive_or_ambiguous_always_requires_review(self):
        for labels in (["sensitive-area"], ["comment-only-ambiguous"],
                       ["display-title", "sensitive-area", "unrecognized"]):
            with self.subTest(labels=labels):
                self.assertEqual(classify(labels), "review-required")

    def test_unknown_or_malformed_is_not_safe(self):
        for labels in ([], ["new-category"], ["display-title", "new-category"],
                       [""], [None], "display-title", None):
            with self.subTest(labels=labels):
                self.assertEqual(classify(labels), "unknown")


if __name__ == "__main__":
    unittest.main()
