import shutil
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import harness, triage

SOURCE = """\
static int read_info(void *in, struct info *info)
{
\tchar skip[16];
\tif (!get_word(&info->depth, in))
\t\treturn 1;
\tinfo->colors = 1 << info->depth;
\tif (!read_block(skip, 16, in))
\t\treturn 1;
\tif (info->depth <= 0)
\t\treturn 1;
\treturn info->colors;
}

static int read_data(void *in, char *out)
{
\tchar buf[16];
\tint total, n = read_block(buf, 16, in);
\ttotal = n + 4;
\tmemcpy(out, buf, n);
\treturn total;
}
"""


class TriageTest(unittest.TestCase):
    def setUp(self):
        self.src = Path(tempfile.mkdtemp())
        (self.src / "lib.c").write_text(SOURCE)

    def tearDown(self):
        shutil.rmtree(self.src, ignore_errors=True)

    def test_registered_callbacks_are_exposed(self):
        # a format reader reached only through a function pointer set at registration
        (self.src / "reader.c").write_text(
            "int read_open_memory(const void *data, size_t size) { return dispatch(); }\n"
            "void support_format(void) { table.read = read_header; }\n"
            "static int read_header(void) { return parse(); }\n")
        graph = harness.CallGraph([
            {"name": "read_open_memory", "file": "reader.c", "line": 1,
             "signature": "int(const void*,size_t)",
             "calls": ["dispatch", "support_format"]},
            {"name": "support_format", "file": "reader.c", "line": 2, "signature": "void()", "calls": [],
             "refs": ["read_header"]},
            {"name": "read_header", "file": "reader.c", "line": 3, "signature": "int()", "calls": ["parse"]},
        ])
        exposed = triage.exposed_functions(self.src, graph)
        self.assertEqual(exposed.get("parse"), "read_open_memory")

    def test_filled_buffer_never_used(self):
        impact = triage.call_impact(self.src, {"file": "lib.c", "line": 7, "callee": "read_block"})
        self.assertEqual(impact, {"unused": ["skip"], "used": []})  # `in` is an input, not filled

    def test_filled_buffer_used(self):
        impact = triage.call_impact(self.src, {"file": "lib.c", "line": 17, "callee": "read_block"})
        self.assertEqual(impact, {"unused": [], "used": ["buf"]})

    def test_uses_of_a_field_across_the_file(self):
        uses = triage.value_uses(self.src, "lib.c", 6)
        self.assertEqual((uses["assigned"], uses["used_at"]), ("info->colors", [11]))

    def test_uses_of_a_local_within_its_function(self):
        uses = triage.value_uses(self.src, "lib.c", 18)
        self.assertEqual((uses["assigned"], uses["used_at"]), ("total", [17, 20]))

    def test_location_from_a_stack_frame(self):
        self.assertEqual(triage._location("read_info /work/src/lib/x.c:6:20"), ("lib/x.c", 6))

    def test_suggestions(self):
        def suggest(fuzzing, impact=None):
            return triage.suggest_finding({"fuzzing": fuzzing, "impact": impact or {}})["decision"]

        self.assertEqual(suggest(None), "needs-verify")
        asan = {"verdict": "memory-error", "errors": [{"kind": "AddressSanitizer: heap-buffer-overflow"}]}
        self.assertEqual(suggest(asan), "vulnerability")
        hit = {"verdict": "condition-hit", "hit_by": 3}
        self.assertEqual(suggest(hit, {"unused": ["skip"]}), "ignore")
        self.assertEqual(suggest(hit, {"used": ["buf"]}), "bug")
        short = {"verdict": "reached", "reached_by": 9, "fuzzed": {"seconds": 120, "jobs": 4}}
        long = {"verdict": "reached", "reached_by": 9, "fuzzed": {"seconds": 3600, "jobs": 4}}
        self.assertEqual((suggest(short), suggest(long)), ("needs-verify", "ignore"))
        write = triage.suggest_error({"error": {"kind": "AddressSanitizer: heap-use-after-free"}})
        ub = triage.suggest_error({"error": {"kind": "UBSan: shift exponent -3 is negative"}})
        self.assertEqual((write["decision"], ub["decision"]), ("vulnerability", "bug"))


if __name__ == "__main__":
    unittest.main()
