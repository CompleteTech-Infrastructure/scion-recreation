"""Fictional read receipts: no filesystem, transport, or authorization involved."""
import unittest


def matches_read_receipt(request, receipt):
    """Compare a fictional request and its expected bytes with a delivery receipt."""
    fields = ("object", "revision", "offset", "requested")
    if any(k not in request or k not in receipt or request[k] != receipt[k] for k in fields):
        return False
    if any(not isinstance(request[k], str) or not request[k] for k in ("object", "revision")):
        return False
    offset, count = request.get("offset"), request.get("requested")
    expected, delivered = request.get("content"), receipt.get("delivered")
    if (type(offset) is not int or type(count) is not int or offset < 0 or count < 0
            or type(receipt["offset"]) is not int or type(receipt["requested"]) is not int
            or not isinstance(expected, bytes) or not isinstance(delivered, bytes)):
        return False
    return delivered == expected[offset:offset + count]


class ReadReceiptTest(unittest.TestCase):
    def setUp(self):
        self.request = {"object": "fictional-object", "revision": "rev-a", "offset": 1,
                        "requested": 3, "content": b"a\x00bcd"}
        self.receipt = {"object": "fictional-object", "revision": "rev-a", "offset": 1,
                        "requested": 3, "delivered": b"\x00bc"}

    def test_exact_range_and_metadata(self):
        self.assertTrue(matches_read_receipt(self.request, self.receipt))
        for field, value in (("object", "other"), ("revision", "rev-b"),
                             ("offset", 0), ("requested", 4)):
            with self.subTest(field=field):
                self.assertFalse(matches_read_receipt(self.request, dict(self.receipt, **{field: value})))

    def test_short_long_and_wrong_bytes_fail(self):
        for payload in (b"\x00b", b"\x00bcd", b"\x00bd", b""):
            with self.subTest(payload=payload):
                self.assertFalse(matches_read_receipt(self.request, dict(self.receipt, delivered=payload)))

    def test_eof_and_zero_length(self):
        for offset, count, payload in ((4, 9, b"d"), (5, 2, b""), (8, 2, b""), (1, 0, b"")):
            with self.subTest(offset=offset, count=count):
                request = dict(self.request, offset=offset, requested=count)
                receipt = dict(self.receipt, offset=offset, requested=count, delivered=payload)
                self.assertTrue(matches_read_receipt(request, receipt))
                self.assertFalse(matches_read_receipt(request, dict(receipt, delivered=payload + b"x")))

    def test_invalid_boundary_or_missing_content_fails(self):
        for field, value in (("offset", -1), ("requested", -1), ("offset", True),
                             ("requested", "3"), ("content", None)):
            with self.subTest(field=field):
                request = dict(self.request, **{field: value})
                receipt = dict(self.receipt)
                if field in receipt:
                    receipt[field] = value
                self.assertFalse(matches_read_receipt(request, receipt))
        self.assertFalse(matches_read_receipt(self.request, dict(self.receipt, delivered=None)))
        self.assertFalse(matches_read_receipt(self.request, dict(self.receipt, offset=True)))
        self.assertFalse(matches_read_receipt(self.request, dict(self.receipt, requested=3.0)))
        for field in ("object", "revision", "offset", "requested"):
            request, receipt = dict(self.request), dict(self.receipt)
            del request[field]
            del receipt[field]
            self.assertFalse(matches_read_receipt(request, receipt))


if __name__ == "__main__":
    unittest.main()
