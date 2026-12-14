"""Classify fictional display labels; this is not an authorization policy."""

SAFE_LABELS = frozenset({"display-title", "display-spacing"})
REVIEW_LABELS = frozenset({"sensitive-area", "comment-only-ambiguous"})


def classify(labels):
    """Return a conservative display classification for a nonempty label list."""
    if not isinstance(labels, list) or not labels or any(
        not isinstance(label, str) or not label for label in labels
    ):
        return "unknown"
    if any(label in REVIEW_LABELS for label in labels):
        return "review-required"
    if all(label in SAFE_LABELS for label in labels):
        return "explicitly-classifiable"
    return "unknown"
