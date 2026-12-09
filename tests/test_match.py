"""End-to-end checks of the matcher on a real Joern graph of tests/fixtures/scan/sample.c.

Skipped when Joern is not installed. Building the graph takes about half a minute.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import csyntax, graph, match
from callsite_hunter.backends import joern

FIXTURE = Path(__file__).parent / "fixtures" / "scan"

RET = {"type": "I", "callee": "gdGetBuf",
       "check": {"value": {"kind": "return"}, "operator": "!=",
                 "compared_to": {"kind": "argument", "index": 1, "text": "size"}}}
SCANF = {"type": "I", "callee": "sscanf",
         "check": {"value": {"kind": "return"}, "operator": "!=",
                   "compared_to": {"kind": "constant", "text": "1"}}}
OUT = {"type": "I", "callee": "gdGetWord", "check": {"value": {"kind": "output", "index": 0}}}
ALLOC = {"type": "II", "callee": "gdMalloc",
         "critical_args": [{"index": 0, "checked": ["gdImageSX(im)"], "shape": ["*"], "factors": 2}]}


def have_joern():
    try:
        joern.joern_home()
        return True
    except joern.JoernError:
        return False


@unittest.skipUnless(have_joern(), "Joern is not installed")
class MatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        src = cls.tmp / "src"
        shutil.copytree(FIXTURE, src)
        joern.parse(src, cls.tmp / "cpg.bin", cls.tmp / "joern.log")
        joern.export(cls.tmp / "cpg.bin", ["gdGetBuf", "gdGetWord", "gdMalloc", "sscanf", "create"],
                     cls.tmp / "graph.jsonl", cls.tmp / "joern.log")
        cls.methods = {m.name: m for m in graph.load(cls.tmp / "graph.jsonl")}
        constants = joern.constant_macros(src)
        exits = set(csyntax.exit_names(src)) | csyntax.DEFAULT_EXITS
        for m in cls.methods.values():
            m.constants = constants
            m.exits = exits

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def verdict(self, function, pattern):
        m = self.methods[function]
        [call] = m.calls(pattern["callee"])
        callee = self.methods.get(pattern["callee"])
        return match.check(m, call, pattern, callee, self.methods.get)

    def assertVerdict(self, function, pattern, verdict, status):
        v = self.verdict(function, pattern)
        self.assertEqual((v["verdict"], v["status"]), (verdict, status), f"{function}: {v}")

    def test_return_value(self):
        self.assertVerdict("ret_ignored", RET, "finding", "ignored")
        self.assertVerdict("ret_checked", RET, "ok", "checked")
        self.assertVerdict("ret_macro", RET, "ok", "checked")          # through #define ReadOK
        self.assertVerdict("ret_other", RET, "weak", "checked-differently")
        self.assertVerdict("ret_sizeof", RET, "ok", "checked")         # sizeof(h) == 18
        self.assertVerdict("ret_later", RET, "ok", "checked")          # second check, CHUNK macro
        self.assertVerdict("ret_count", RET, "ok", "count-used")
        self.assertVerdict("ret_returned", RET, "skip", "returned")
        self.assertVerdict("ret_unchecked", RET, "finding", "stored-unchecked")
        self.assertVerdict("ret_field", RET, "skip", "stored-in-field")    # read elsewhere
        self.assertVerdict("ret_nested", RET, "ok", "checked")          # declared in a nested block
        m = self.methods["ret_nested"]
        [call] = m.calls("gdGetBuf")
        self.assertTrue(match._later_uses(m, m.parent[call], "got"))

    def test_scanf_compares_with_its_own_format(self):
        self.assertVerdict("scan_ok", SCANF, "ok", "checked")
        self.assertVerdict("scan_short", SCANF, "weak", "checked-differently")

    def test_output_argument(self):
        self.assertVerdict("out_checked", OUT, "ok", "checked")
        self.assertVerdict("out_unchecked", OUT, "finding", "unchecked-output")
        self.assertVerdict("out_to_checker", OUT, "ok", "callee-checks")
        self.assertVerdict("out_index", OUT, "finding", "unchecked-output")
        self.assertVerdict("out_copied", OUT, "skip", "no-risky-use")     # copying a value is fine
        self.assertVerdict("out_loop", OUT, "finding", "unchecked-output")  # a bound isn't a check
        self.assertVerdict("out_cast", OUT, "finding", "unchecked-output")  # (int *)&c is c
        self.assertVerdict("out_param", OUT, "skip", "escapes-to-caller")
        # the arithmetic on n uses the value assigned just before it, not the one read
        self.assertVerdict("out_overwritten", OUT, "skip", "no-risky-use")

    def test_argument_guard(self):
        self.assertVerdict("alloc_guarded", ALLOC, "ok", "guarded")
        self.assertVerdict("alloc_unguarded", ALLOC, "finding", "missing-guard")
        self.assertVerdict("alloc_one_factor", ALLOC, "skip", "other-shape")
        self.assertVerdict("alloc_constant", ALLOC, "skip", "constant")
        self.assertVerdict("alloc_derived", ALLOC, "ok", "guarded")    # size = w * h, w checked
        self.assertVerdict("alloc_bail", ALLOC, "ok", "guarded")       # BAIL() never returns
        # An `if` before the call that doesn't stop it is not a guard.
        self.assertVerdict("alloc_if_before", ALLOC, "finding", "missing-guard")

    def test_parameters_are_reported(self):
        v = self.verdict("alloc_unguarded", ALLOC)
        self.assertEqual(v["arguments"][0]["from_parameter"], ["h", "w"])


if __name__ == "__main__":
    unittest.main()
