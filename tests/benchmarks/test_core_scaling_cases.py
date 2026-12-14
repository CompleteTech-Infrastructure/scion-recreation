"""Validate fictional input cases; no workload or measurements are executed.

Run: python3 -m unittest discover -s tests/benchmarks -p 'test_*.py' -v
The small counts and labels are examples, not approved qualification profiles.
"""
import copy
import json
from pathlib import Path
import unittest

MANIFEST = Path(__file__).with_name("core_scaling_cases.json")
AXES = ("repository_size", "history_length", "directory_width")
METRICS = {"work", "latency", "tail_latency", "failures"}


def validate(manifest):
    """Reject unmatched or ambiguous input definitions and invented observations."""
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(type(manifest) is dict and set(manifest) == {"version", "fixture", "repeat_ids", "cases"}, "manifest fields")
    require(type(manifest["version"]) is int and manifest["version"] == 1, "version")
    fixture, repeats, cases = manifest["fixture"], manifest["repeat_ids"], manifest["cases"]
    require(type(fixture) is dict and set(fixture) == {"id", "initial_files", "edit", "query"}, "fixture fields")
    require(type(fixture["id"]) is str and bool(fixture["id"].strip()), "fixture id")
    files, edit, query = fixture["initial_files"], fixture["edit"], fixture["query"]
    require(type(files) is dict and len(files) == 1 and all(type(k) is str and k and type(v) is str for k, v in files.items()), "initial files")
    require(type(edit) is dict and set(edit) == {"path", "replacement"} and edit["path"] in files and type(edit["replacement"]) is str and edit["replacement"] != files[edit["path"]], "fixed edit")
    require(type(query) is dict and set(query) == {"kind", "path"} and query["kind"] == "read-path" and query["path"] == edit["path"], "query")
    require(type(repeats) is list and len(repeats) >= 2 and all(type(x) is str and x.strip() for x in repeats) and len(set(repeats)) == len(repeats), "repeat definitions")
    require(type(cases) is list and len(cases) >= 2, "cases")
    ids, dimensions = set(), set()
    for case in cases:
        require(type(case) is dict and set(case) == {"id", *AXES, "fixture", "repeat_ids", "metrics"}, "case fields")
        name = case["id"]
        require(type(name) is str and bool(name.strip()) and name not in ids, "case id")
        ids.add(name)
        require(case["fixture"] == fixture["id"] and case["repeat_ids"] == repeats, "unmatched fixture or repeats")
        require(all(type(case[axis]) is int and case[axis] > 0 for axis in AXES), "axis values")
        point = tuple(case[axis] for axis in AXES)
        require(point not in dimensions, "duplicate dimensions")
        dimensions.add(point)
        metrics = case["metrics"]
        require(type(metrics) is dict and set(metrics) == METRICS and all(value is None for value in metrics.values()), "metrics must be explicitly unobserved")
    baseline = tuple(cases[0][axis] for axis in AXES)
    for index, axis in enumerate(AXES):
        require(any(point[index] > baseline[index] and all(point[j] == baseline[j] for j in range(len(AXES)) if j != index) for point in dimensions), "missing isolated " + axis + " comparison")


class CaseMatrixTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_manifest(self):
        validate(self.manifest)

    def test_rejects_unmatched_inputs_and_observations(self):
        mutations = [
            lambda m: m["cases"][1].update(fixture="other"),
            lambda m: m["fixture"]["edit"].update(path="missing"),
            lambda m: m["cases"][1].update(repeat_ids=["repeat-2", "repeat-1", "repeat-3"]),
            lambda m: m["cases"][1]["metrics"].update(latency=0),
            lambda m: m["cases"][1]["metrics"].pop("failures"),
            lambda m: m["cases"][1].update(repository_size=True),
            lambda m: m["cases"].pop(),
            lambda m: m["cases"][1].update(id=m["cases"][0]["id"]),
            lambda m: m["repeat_ids"].append("repeat-1"),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                candidate = copy.deepcopy(self.manifest)
                mutate(candidate)
                with self.assertRaises(ValueError):
                    validate(candidate)


if __name__ == "__main__":
    unittest.main()
