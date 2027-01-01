import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import harness, review, triage
from callsite_hunter.backends import joern
from callsite_hunter.workspace import Project, Workspace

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



class UntestedTest(unittest.TestCase):
    def test_a_finding_that_was_not_tested_says_so(self):
        for verdict, words in (("no-seeds", "add seeds"), ("no-probe", "read the code")):
            found = triage.suggest_finding({"fuzzing": {"verdict": verdict}})
            self.assertEqual(found["decision"], "needs-verify")
            self.assertIn(words, found["reason"])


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
        write = triage.suggest_error({"error": {"kind": "AddressSanitizer: heap-use-after-free"}})
        ub = triage.suggest_error({"error": {"kind": "UBSan: shift exponent -3 is negative"}})
        self.assertEqual((write["decision"], ub["decision"]), ("vulnerability", "bug"))

    def test_not_triggered_never_means_safe(self):
        def suggest(verdict, condition, seconds):
            return triage.suggest_finding({"fuzzing": {
                "verdict": verdict, "reached_by": 9, "probe": {"condition": condition},
                "fuzzed": {"seconds": seconds, "jobs": 4}}})

        for seconds, advice in ((120, "fuzz longer"), (360000, "read the code")):
            tested = suggest("reached", "n > 4", seconds)
            self.assertEqual(tested["decision"], "needs-verify")
            self.assertIn("does not show the call is safe", tested["reason"])
            self.assertIn(advice, tested["reason"])
            # `reached` without a condition is how results from before `reached-untested` say it
            for verdict in ("reached-untested", "reached"):
                untested = suggest(verdict, None, seconds)
                self.assertEqual(untested["decision"], "needs-verify")
                self.assertIn("no condition to test", untested["reason"])


CALLS = """\
int fill(char *buf, int size)
{
\tif (size < 0)
\t\treturn -1;
\treturn size;
}

int first(void)
{
\tint n = fill(a, 16);
\tif (n < 0)
\t\treturn 1;
\treturn use(n);
}

int second(void)
{
\tint n = fill(b, 16);
\treturn use(n);
}

int entry(void) { return second(); }
"""


class ReviewPageTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.spaces = [self.project(name) for name in ("one", "two")]

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def project(self, name):
        w = Workspace(Project("o", name), self.root)
        fix = w.collect_dir / "analyzer" / "final" / "CVE-1"
        for folder in (w.scan_dir / "src", w.select_dir, fix):
            folder.mkdir(parents=True)
        (w.scan_dir / "src" / "lib.c").write_text(CALLS)
        (w.scan_dir / "src.commit").write_text("c0\n")
        (fix / "patch.diff").write_text("@@ -1 +1,2 @@\n n = fill(c, 8);\n+if (n < 0) return;\n")
        (w.select_dir / "patterns.json").write_text(json.dumps([
            {"id": "CVE-1#1", "cve": "CVE-1", "callee": "fill", "type": "I",
             "check": {"value": {"kind": "return"}, "condition": "(n < 0)"}}]))
        self.report(w, 18)
        functions = [{"name": n, "file": "lib.c", "line": a, "line_end": b, "signature": "int()", "calls": c}
                     for n, a, b, c in (("fill", 1, 6, []), ("first", 8, 14, ["fill"]),
                                        ("second", 16, 20, ["fill"]), ("entry", 22, 22, ["second"]))]
        script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
        (w.scan_dir / "callgraph.json").write_text(json.dumps({"functions": functions}))
        (w.scan_dir / "callgraph.meta.json").write_text(json.dumps({"commit": "c0", "exporter": script}))
        return w

    def report(self, w, line):
        """What stage 3 writes; line None: the scan reports nothing."""
        ok = {"pattern": "CVE-1#1", "type": "I", "callee": "fill", "file": "lib.c", "line": 10,
              "function": "first", "code": "fill(a, 16)", "verdict": "ok", "status": "checked",
              "check": {"line": 11}}
        bad = {**ok, "line": line, "function": "second", "code": "fill(b, 16)", "verdict": "finding",
               "status": "stored-unchecked", "check": None}
        (w.scan_dir / "sites.json").write_text(json.dumps([ok, bad] if line else [ok]))
        (w.scan_dir / "findings.json").write_text(json.dumps(
            [{**bad, "patterns": ["CVE-1#1"], "cves": ["CVE-1"]}] if line else []))

    def fill_in(self, path, item_id, text):
        page = path.read_text()
        start = page.index(f" {item_id}\n") + len(item_id) + 2
        path.write_text(page[:start] + text + "```" + page[page.index("```", start) + 3:])

    def test_page_has_what_a_reader_needs(self):
        w = self.spaces[0]
        triage.triage(w)
        text = (w.triage_dir / "review.md").read_text()
        for part in (">    18 \tint n = fill(b, 16);",             # the flagged call, in its function
                     "+if (n < 0) return;",                       # the original fix
                     "int fill(char *buf, int size)",             # the callee and how it returns
                     "`return -1;`, inside `if (size < 0)` (line 4)",
                     "`entry` in `lib.c` calls it",               # callers
                     ">    10 \tint n = fill(a, 16);",             # another call that checks
                     "1 of 2 judged calls of fill() follow this rule"):
            self.assertIn(part, text)

    def test_decisions_from_the_page_are_kept(self):
        w = self.spaces[0]
        path = w.triage_dir / "review.md"
        item = triage.triage(w)[0]
        self.fill_in(path, item["id"], "decision: Guarded\nconfidence: high\nevidence: line 3\nand line 4\n")
        for _ in range(2):  # saved by the first run, kept by the second
            item = triage.triage(w)[0]
            self.assertEqual((item["decision"], item["confidence"], item["notes"]),
                             ("guarded", "high", "line 3\nand line 4"))
        self.fill_in(path, item["id"], "decision:\nconfidence:\nevidence: line 5\n")  # only a new note
        item = triage.triage(w)[0]
        self.assertEqual((item["decision"], item["notes"]), ("guarded", "line 5"))

    def test_decision_survives_a_moved_line_and_a_vanished_finding(self):
        w = self.spaces[0]
        saved = w.triage_dir / "triage.json"
        items = triage.triage(w)
        items = json.loads(saved.read_text())
        items[0].update(decision="unclear", notes="ask upstream")
        saved.write_text(json.dumps(items))
        self.report(w, 19)
        self.assertEqual([i["decision"] for i in triage.triage(w)], ["unclear"])
        self.report(w, None)
        for _ in range(2):
            gone = triage.triage(w)
            self.assertEqual([(i["decision"], i["gone"]) for i in gone], [("unclear", True)])
        self.assertIn("no longer reported", (w.triage_dir / "review.md").read_text())
        self.report(w, 19)
        self.assertEqual([(i["decision"], i.get("gone")) for i in triage.triage(w)], [("unclear", None)])

    def test_a_wrong_label_stops_before_anything_is_overwritten(self):
        w = self.spaces[0]
        path = w.triage_dir / "review.md"
        self.fill_in(path, triage.triage(w)[0]["id"], "decision: maybe\nconfidence:\nevidence: x\n")
        before = path.read_text()
        with self.assertRaisesRegex(ValueError, "maybe"):
            triage.triage(w)
        self.assertEqual(path.read_text(), before)

    def test_projects_together(self):
        out = self.root / "all"
        items = triage.triage_projects(self.spaces, out)
        self.assertEqual([i["project"] for i in items], ["o/one", "o/two"])
        self.fill_in(out / "review.md", items[0]["id"],
                     "decision: harmless\nconfidence: low\nevidence: unused\n")
        items = triage.triage_projects(self.spaces, out)
        # a decision goes to its own project's triage.json and moves the finding to the end
        self.assertEqual([(i["project"], i["decision"]) for i in items],
                         [("o/two", None), ("o/one", "harmless")])
        self.assertEqual(json.loads((self.spaces[0].triage_dir / "triage.json").read_text())[0]["decision"],
                         "harmless")
        self.assertIn("## By callee", (out / "ranking.md").read_text())

    def test_a_form_feed_does_not_shift_lines(self):
        w = self.spaces[0]
        (w.scan_dir / "src" / "lib.c").write_text(CALLS.replace("\treturn size;", "\t\f\treturn size;"))
        triage.triage(w)
        text = (w.triage_dir / "review.md").read_text()
        self.assertIn(">    18 \tint n = fill(b, 16);", text)
        self.assertIn(">   18 \tint n", triage.excerpt(w.scan_dir / "src", "lib.c", 18))

    def test_code_cannot_close_its_block(self):
        self.assertEqual(review.fenced("a ``` b")[0], "````c")


if __name__ == "__main__":
    unittest.main()
