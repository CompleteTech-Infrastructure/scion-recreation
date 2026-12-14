"""Check fictional, pre-supplied search page observations against expectations.

This is a fixture contract, not a search API or an authorization check. Labels are
opaque test data; they do not establish index or policy freshness.
"""


def check_pages(expected_records, expected_snapshot, expected_freshness, page_size, pages):
    """Raise ValueError if observations do not match the supplied expectation."""
    if type(page_size) is not int or page_size <= 0:
        raise ValueError("page_size must be a positive integer")
    if not isinstance(expected_records, list) or not isinstance(pages, list):
        raise ValueError("records and pages must be lists")
    if not all(isinstance(label, str) and label for label in (expected_snapshot, expected_freshness)):
        raise ValueError("expected labels must be nonempty strings")
    for record in expected_records:
        if not isinstance(record, dict) or set(record) != {"path", "snippet"} or not all(
            isinstance(record[k], str) and record[k] for k in ("path", "snippet")
        ):
            raise ValueError("invalid expected record")
    # The expected order is supplied independently; this check makes no claim
    # about ranking or the correctness of a real query.
    expected_page_count = max(1, (len(expected_records) + page_size - 1) // page_size)
    if len(pages) != expected_page_count:
        raise ValueError("incorrect page count")
    for index, page in enumerate(pages):
        if not isinstance(page, dict) or set(page) != {"records", "total", "snapshot", "freshness", "next"}:
            raise ValueError("invalid page")
        if type(page["total"]) is not int or page["total"] != len(expected_records):
            raise ValueError("incorrect total")
        if page["snapshot"] != expected_snapshot or page["freshness"] != expected_freshness:
            raise ValueError("inconsistent labels")
        if page["records"] != expected_records[index * page_size:(index + 1) * page_size]:
            raise ValueError("incorrect page records")
        # Fixture continuation labels are opaque except for equality between
        # repeated observations; presence is the only required property here.
        continuation = page["next"]
        if index + 1 == len(pages):
            if continuation is not None:
                raise ValueError("last page has continuation")
        elif not isinstance(continuation, str) or not continuation:
            raise ValueError("missing continuation")


def check_replay(first, replay):
    """Repeated observations of the same fictional request must agree."""
    if first != replay:
        raise ValueError("replay changed")
