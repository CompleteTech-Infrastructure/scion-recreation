"""Exercise the static fixture through a real browser's rendered DOM."""
import pathlib
import subprocess
import unittest
from html.parser import HTMLParser

FIXTURE = pathlib.Path(__file__).with_name("fixture.html")


class Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data.strip())


class ReviewFixtureTests(unittest.TestCase):
    def test_rendered_fixture_has_labeled_examples_and_empty_state(self):
        result = subprocess.run(
            ["google-chrome", "--headless", "--no-sandbox", "--disable-gpu",
             "--disable-dev-shm-usage", "--dump-dom", FIXTURE.as_uri()],
            capture_output=True, text=True, timeout=30, check=True,
        )
        doc = Document()
        doc.feed(result.stdout)
        self.assertIn(("html", {"lang": "en"}), doc.elements)
        self.assertIn(("main", {}), doc.elements)
        self.assertIn(("section", {"aria-labelledby": "examples-title"}), doc.elements)
        self.assertIn(("section", {"aria-labelledby": "empty-title"}), doc.elements)
        self.assertIn(("article", {"aria-labelledby": "example-unknown"}), doc.elements)
        self.assertEqual(sum(tag == "span" and attrs.get("class") == "badge"
                             for tag, attrs in doc.elements), 2)
        for label in ("Open", "Unknown", "No reviews to display.",
                      "Fictional examples for presentation only. These are not real reviews."):
            self.assertIn(label, doc.text)
        self.assertFalse(any(tag in {"script", "form", "iframe"} for tag, _ in doc.elements))


if __name__ == "__main__":
    unittest.main()
