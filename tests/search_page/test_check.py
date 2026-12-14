import copy
import unittest

from check import check_pages, check_replay


class SearchPageFixtureTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            {"path": "a.txt", "snippet": "first"},
            {"path": "b.txt", "snippet": "second"},
            {"path": "c.txt", "snippet": "third"},
        ]
        self.pages = [
            {"records": self.records[:2], "total": 3, "snapshot": "snapshot-A", "freshness": "index-A", "next": "opaque-A"},
            {"records": self.records[2:], "total": 3, "snapshot": "snapshot-A", "freshness": "index-A", "next": None},
        ]

    def check(self, pages):
        check_pages(self.records, "snapshot-A", "index-A", 2, pages)

    def test_valid_pages_and_replay(self):
        self.check(self.pages)
        check_replay(self.pages, copy.deepcopy(self.pages))
        check_pages([], "snapshot-A", "index-A", 2, [
            {"records": [], "total": 0, "snapshot": "snapshot-A", "freshness": "index-A", "next": None}
        ])

    def test_page_content_and_count_errors(self):
        for mutate in (
            lambda p: p[1]["records"].append(self.records[0]),
            lambda p: p[0]["records"].reverse(),
            lambda p: p[0].update(total=2),
            lambda p: p[0].update(total=True),
            lambda p: p.pop(),
        ):
            pages = copy.deepcopy(self.pages)
            mutate(pages)
            with self.subTest(pages=pages), self.assertRaises(ValueError):
                self.check(pages)

    def test_labels_and_continuations(self):
        for page, key, value in ((1, "snapshot", "snapshot-B"), (1, "freshness", "index-B"),
                                 (0, "next", None), (1, "next", "extra")):
            pages = copy.deepcopy(self.pages)
            pages[page][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(pages)
        changed = copy.deepcopy(self.pages)
        changed[0]["next"] = "other"
        with self.assertRaises(ValueError):
            check_replay(self.pages, changed)

    def test_malformed_inputs(self):
        for size in (0, -1, True):
            with self.subTest(size=size), self.assertRaises(ValueError):
                check_pages(self.records, "snapshot-A", "index-A", size, self.pages)
        pages = copy.deepcopy(self.pages)
        del pages[0]["freshness"]
        with self.assertRaises(ValueError):
            self.check(pages)


if __name__ == "__main__":
    unittest.main()
