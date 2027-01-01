"""Stage 5 from end to end on an invented library with known mistakes (tests/fixtures/verify).

Needs Docker and a few minutes, so it only runs when asked:

    CSH_DOCKER_TESTS=1 python -m unittest tests.test_verify_docker

CSH_TEST_DIR keeps the results in that folder instead of a temporary one.
"""

import hashlib
import json
import logging
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import verify
from callsite_hunter.backends import joern
from callsite_hunter.workspace import Project, Workspace

FIXTURE = Path(__file__).with_name("fixtures") / "verify"


def result(op, text=None, kind="constant", index=None):
    return {"type": "I", "check": {"value": {"kind": "return"}, "operator": op, "polarity": "failure",
                                   "compared_to": {"kind": kind, "text": text, "index": index}}}


PATTERNS = {
    "null": result("==", "NULL"),
    "short": result("!=", "size", "argument", 1),
    "size": {"type": "II", "critical_args": [{"index": 0, "shape": ["*"]}]},
    "note": {"type": "II", "critical_args": [{"index": 1, "shape": []}]},
    "entry": {"type": "II", "critical_args": [{"index": 0, "shape": []}], "guard": {"requires": [
        {"index": 0, "operator": ">", "bound": {"kind": "constant", "text": "200"}}]}},
}
# (file, function, callee, code, patterns), numbered from 1
FINDINGS = [
    ("page.c", "copy_unchecked", "page_clone", "page_clone(from)", ["null"]),
    ("page.c", "copy_checked", "page_clone", "page_clone(from)", ["null"]),
    ("page.c", "scale", "pixels_new", "pixels_new((unsigned short)(w * h))", ["size"]),
    ("page.c", "header", "page_read", "page_read(head, 8, data, size)", ["null", "short"]),
    ("page.c", "reserve", "pages_reserve", "pages_reserve(size)", ["null"]),
    ("page.c", "page_run", "note_set", "note_set(&p, data[1])", ["note"]),
    ("index.c", "index_entry", "lookup", "lookup(number)", ["entry"]),
    ("index.c", "bare_run", "note_set", "note_set(&(struct page){1, 0}, data[0])", ["note"]),
]
CALLS = {
    "page.c": {"page_clone": ["malloc"], "pixels_new": ["malloc"], "pages_reserve": ["malloc"],
               "page_read": ["memcpy"], "note_set": [], "copy_unchecked": ["page_clone", "free"],
               "copy_checked": ["page_clone", "free"], "scale": ["pixels_new", "memset", "free"],
               "legend": [], "header": ["page_read", "legend"], "reserve": ["pages_reserve", "free"],
               "page_run": ["copy_unchecked", "copy_checked", "scale", "header", "reserve", "note_set"]},
    "index.c": {"lookup": [], "index_entry": ["lookup"], "index_open": ["index_entry", "abort"],
                "misc_run": ["index_entry"], "bare_run": ["note_set"]},
}


def make_workspace(root):
    """What stages 2 and 3 would have written for the fixture."""
    workspace = Workspace(Project("example", "toy"), root)
    scan = workspace.scan_dir
    workspace.select_dir.mkdir(parents=True)
    shutil.copytree(FIXTURE, scan / "src")

    def line(file, text, after=""):
        lines = (FIXTURE / file).read_text().splitlines()
        start = next(i for i, x in enumerate(lines) if f"{after}(" in x and not x.startswith("\t"))
        return next(i for i, x in enumerate(lines, 1) if i > start and text in x)

    findings = [{"file": file, "function": function, "callee": callee, "code": code,
                 "line": line(file, code, function), "type": PATTERNS[ids[0]]["type"],
                 "patterns": ids, "cves": [], "status": "example"}
                for file, function, callee, code, ids in FINDINGS]
    functions = [{"name": name, "file": file, "line": line(file, name + "(", name), "signature": "",
                  "calls": calls, "refs": []} for file, defs in CALLS.items() for name, calls in defs.items()]
    exporter = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    patterns = [{"id": k, **p} for k, p in PATTERNS.items()]
    for path, data in ((workspace.select_dir / "patterns.json", patterns), (scan / "findings.json", findings),
                       (scan / "callgraph.json", {"functions": functions}),
                       (scan / "callgraph.meta.json", {"commit": "example", "exporter": exporter})):
        path.write_text(json.dumps(data, indent=1))
    (scan / "src.commit").write_text("example\n")
    return workspace


@unittest.skipUnless(os.environ.get("CSH_DOCKER_TESTS"), "set CSH_DOCKER_TESTS=1 to run Docker")
class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
        cls.root = Path(os.environ.get("CSH_TEST_DIR") or tempfile.mkdtemp())
        workspace = make_workspace(cls.root)
        targets, cls.other = verify.verify(workspace, seconds=30, jobs=2, inject=True)
        cls.targets = {t["finding"]: t for t in targets}
        cls.missed = json.loads((workspace.verify_dir / "unreproduced.json").read_text())

    @classmethod
    def tearDownClass(cls):
        if not os.environ.get("CSH_TEST_DIR"):
            shutil.rmtree(cls.root, ignore_errors=True)

    def test_verdicts(self):
        self.assertEqual({n: t.get("verdict") for n, t in self.targets.items()}, {
            1: "reached", 2: "reached", 3: "memory-error", 4: "condition-hit", 5: "memory-error",
            6: "reached-untested", 7: "condition-hit", 8: "no-seeds"})

    def test_errors_are_credited_by_connection(self):
        self.assertIn("the call allocated or freed the memory",
                      {e["connection"] for e in self.targets[3]["errors"]})
        self.assertTrue(all("`all`" in e["connection"] for e in self.targets[5]["errors"]))
        legend = [e for e in self.other if e["where"].startswith("legend ")]
        self.assertEqual(len(legend), 1)      # not blamed on the short read before it
        self.assertEqual([e for e in self.other if not e["where"].startswith("legend ")], [])

    def test_only_the_pattern_that_happened_is_hit(self):
        null, short = self.targets[4]["probe"]["conditions"]
        self.assertEqual(null["hit_by"], 0)
        self.assertGreater(short["hit_by"], 0)

    def test_second_harness(self):
        self.assertEqual([t["harness"] for t in self.targets[7]["tried"]], ["index_fuzzer", "misc_fuzzer"])
        self.assertEqual(self.targets[7]["harness"], "misc_fuzzer")

    def test_crash_that_does_not_reproduce_is_reported(self):
        self.assertTrue(self.missed)
        self.assertTrue(all(m["evidence"] for m in self.missed))

    def test_injected_failure(self):
        found = {n: self.targets[n]["injected"]["result"] for n in (1, 2, 3)}
        self.assertEqual(found, {1: "error", 2: "no-error", 3: "not-injected"})
        self.assertIn("`copy`", self.targets[1]["injected"]["errors"][0]["connection"])


if __name__ == "__main__":
    unittest.main()
