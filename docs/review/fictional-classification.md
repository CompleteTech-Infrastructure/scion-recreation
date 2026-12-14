# Fictional display classification fixture

This fixture illustrates conservative classification of **declared fictional labels**.
It does not inspect changes or paths, determine whether a comment is benign, assign
reviewers, authorize a change, or implement repository policy. Its result must not
be used to skip review. Real classification requires an owner or specialist to
consider the actual change and applicable policy.

| Input labels | Fixture result | Meaning |
| --- | --- | --- |
| Only `display-title` and/or `display-spacing` | `explicitly-classifiable` | All labels are in this fictional example's explicit list. |
| Any `sensitive-area` or `comment-only-ambiguous` | `review-required` | A review label takes precedence, including when mixed with unknown labels. A real sensitive or ambiguous change needs owner/specialist review. |
| Empty, malformed, or any other combination | `unknown` | The fixture cannot classify it; seek review rather than infer safety. |

Labels are exact and case-sensitive. Callers supply a nonempty list of nonempty
strings; invalid input is `unknown`. Comment-only status alone does not establish
safety, and adversarial or ambiguous comments require stronger review. The fixture
has no connection to the separate independent-approval decision receipt.

Run the supported fixture from the repository root:

```sh
python3 -m unittest discover -s tests/review -p 'test_classify_display.py' -v
```
