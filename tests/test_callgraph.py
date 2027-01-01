"""The exported call graph: which functions' addresses are taken where. Needs Joern."""

import json
import tempfile
import unittest
from pathlib import Path

from callsite_hunter.backends import joern
from tests.test_match import have_joern

FIXTURE = Path(__file__).parent / "fixtures" / "callgraph"


@unittest.skipUnless(have_joern(), "Joern is not installed")
class AddressTakenTest(unittest.TestCase):
    def test_only_real_uses_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            joern.parse(FIXTURE, tmp / "cpg.bin", tmp / "log")
            joern.export(tmp / "cpg.bin", [], tmp / "calls.json", tmp / "log", mode="callgraph")
            functions = json.loads((tmp / "calls.json").read_text())["functions"]
        refs = {f["name"]: f["refs"] for f in functions}
        # A table in the file counts for every function of the file. Definitions, prototypes and
        # what another function refers to don't.
        self.assertEqual(refs["small"], ["in_table"])
        self.assertEqual(refs["user"], ["in_table", "returned"])


if __name__ == "__main__":
    unittest.main()
