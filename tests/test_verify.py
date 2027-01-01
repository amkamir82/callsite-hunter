"""Stage 5 pieces that run without Docker: probes (compiled with the host's C compiler and run),
harness planning on a small call graph, and reading replay logs."""

import binascii
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import csyntax, fuzz, harness, probe, verify
from callsite_hunter.__main__ import VERDICT_TEXT

CC = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")

PROGRAM = r"""
#include <stdio.h>
#include <stdlib.h>
static long ret;
int get(char *b, int size, void *f) { (void)b; (void)size; (void)f; return (int)ret; }
int get_word(int *out, void *f) { (void)f; *out = (int)ret; return 1; }
int read_it(void) { char b[24]; if (!get(b, 24, 0)) return -1; return 0; }
int colors(void) { int n; if (!get_word(&n, 0)) return -1; return n; }
int parse(const char *s) { int r, g, b, a = 0;
	if (sscanf(s, "%d %d %d %d", &r, &g, &b, &a) < 3) return -1; return a; }
static size_t last; void *alloc(size_t n) { last = n; return 0; }
size_t area(size_t w, size_t h) { alloc((size_t)w * (size_t)h * sizeof(double)); return last; }
int main(int argc, char **argv)
{
	ret = atol(argv[2]);
	switch (argv[1][0]) {
	case 'r': return read_it() < 0;
	case 'o': return colors() > 256;
	case 's': return parse(argv[2]) < 0;
	case 'm': printf("%zu\n", area(strtoull(argv[2], 0, 0), strtoull(argv[3], 0, 0))); return 0;
	}
	return 2;
}
"""

FAILURE = "failure"
SITES = [
    (1, {"file": "p.c", "line": 7, "callee": "get", "code": "get(b, 24, 0)"},
     [{"type": "I", "check": {"value": {"kind": "return"}, "operator": "!=", "polarity": FAILURE,
                              "compared_to": {"kind": "argument", "index": 1, "text": "size"}}}]),
    (2, {"file": "p.c", "line": 8, "callee": "get_word", "code": "get_word(&n, 0)"},
     [{"type": "I", "check": {"value": {"kind": "output", "index": 0}, "operator": ">", "polarity": FAILURE,
                              "compared_to": {"kind": "expression", "text": "256"}}}]),
    (3, {"file": "p.c", "line": 10, "callee": "sscanf", "code": 'sscanf(s, "%d %d %d %d", &r, &g, &b, &a)'},
     [{"type": "I", "check": {"value": {"kind": "return"}, "operator": "!=", "polarity": FAILURE,
                              "compared_to": {"kind": "constant", "text": "1"}}}]),
    (4, {"file": "p.c", "line": 12, "callee": "alloc",
         "code": "alloc((size_t)w * (size_t)h * sizeof(double))"},
     [{"type": "II", "critical_args": [{"index": 0, "shape": ["*"], "factors": 2}]}]),
]


def check(op, text=None, kind="constant", index=None, value="return", **more):
    """A type I pattern whose check describes the failure."""
    compared = {"kind": kind, "text": text, "index": index} if text or index is not None else None
    return {"type": "I", "check": {"value": {"kind": value, "index": 0}, "operator": op,
                                   "polarity": FAILURE, "compared_to": compared, **more}}


def instrumented(code, sites, faults=None, signatures=None):
    """Probe a piece of C given as text; sites: (number, line, callee, patterns)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.c"
        path.write_text(code)
        records = probe.instrument(path, [
            (n, {"file": "x.c", "line": line, "callee": callee, "code": ""}, patterns)
            for n, line, callee, patterns in sites], signatures, faults)
        return path.read_text(), records


@unittest.skipUnless(CC, "no C compiler")
class ProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        (cls.tmp / "p.c").write_text(PROGRAM)
        cls.records = {r["id"]: r for r in probe.instrument(cls.tmp / "p.c", SITES)}
        subprocess.run([CC, "-O1", "-o", str(cls.tmp / "p"), str(cls.tmp / "p.c")], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_probe(self, *args):
        result = subprocess.run([str(self.tmp / "p"), *args], capture_output=True, text=True,
                                env={**os.environ, "CSH_MODE": "log"})
        reach = {int(n) for n in re.findall(r"^CSH reach (\d+)", result.stderr, re.M)}
        hits = {int(n) for n in re.findall(r"^CSH hit (\d+)", result.stderr, re.M)}
        return reach, hits, result.stdout

    def test_return_value_not_caught_by_the_sites_own_check(self):
        self.assertEqual(self.records[1]["condition"], "(csh_r != (24)) && !(!csh_r)")
        self.assertEqual(self.run_probe("r", "24")[:2], ({1}, set()))   # full read
        self.assertEqual(self.run_probe("r", "0")[:2], ({1}, set()))    # caught by `!get()`
        self.assertEqual(self.run_probe("r", "10")[:2], ({1}, {1}))     # short read goes on

    def test_output_value(self):
        self.assertEqual(self.run_probe("o", "200")[:2], ({2}, set()))
        self.assertEqual(self.run_probe("o", "300")[:2], ({2}, {2}))

    def test_scanf_expects_its_own_conversions(self):
        self.assertEqual(self.records[3]["condition"], "(csh_r != 4) && !(csh_r < 3)")
        self.assertEqual(self.run_probe("s", "1 2 3 4")[:2], ({3}, set()))
        self.assertEqual(self.run_probe("s", "1 2 3")[:2], ({3}, {3}))

    def test_size_overflow_keeps_the_value(self):
        reach, hits, out = self.run_probe("m", "32", "32")
        self.assertEqual((reach, hits, out.strip()), ({4}, set(), str(32 * 32 * 8)))
        reach, hits, out = self.run_probe("m", str(1 << 31), str(1 << 31))
        self.assertEqual(hits, {4})
        self.assertEqual(out.strip(), str((1 << 62) * 8 % (1 << 64)))  # same wrapped value as before

    def test_abort_mode(self):
        result = subprocess.run([str(self.tmp / "p"), "r", "10"], env={**os.environ, "CSH_MODE": "abort"},
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def test_line_numbers_are_kept(self):
        lines = (self.tmp / "p.c").read_text().splitlines()
        self.assertEqual(lines[:2], ['#include "csh_probe.h"', "#line 1"])


class FindCallTest(unittest.TestCase):
    def test_call_through_a_pointer(self):
        code = "void f(struct c *cinfo)\n{\n  buf = (*cinfo->mem->alloc_sarray)\n    (cinfo, 1, 2);\n}\n"
        call = probe.find_call(csyntax.parse(code), 4, "alloc_sarray", "")
        self.assertEqual(csyntax.callee_name(call), "alloc_sarray")

    def test_call_through_a_pointer_with_a_cast(self):
        code = "void f(struct c *p)\n{\n  buf = (ROWS)(*p->mem->alloc_sarray)\n    (p, 1, 2);\n}\n"
        call = probe.find_call(csyntax.parse(code), 3, "alloc_sarray", "")
        self.assertEqual(csyntax.callee_name(call), "alloc_sarray")


class VisibleTest(unittest.TestCase):
    def test_names_of_the_fixed_function_are_not_used_elsewhere(self):
        code = ("static int limit;\nstatic int h(int length);\nint g(int length)\n{\n  return length;\n}\n"
                "int f(int n)\n{\n  /* run-length */\n  return get(n);\n}\n")
        call = probe.find_call(csyntax.parse(code), 10, "get", "")
        self.assertTrue(probe._visible(call, "n + limit + MAX_SIZE"))
        self.assertFalse(probe._visible(call, "length"))
        self.assertFalse(probe._visible(call, "run"))
        self.assertIsNone(probe.return_condition(call, check(">", "length", "expression"), {})["condition"])


class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.src = Path(tempfile.mkdtemp())
        (self.src / "lib").mkdir()
        (self.src / "lib" / "img.h").write_text("void *load_ptr(int size, void *data);\n")
        (self.src / "lib" / "img.c").write_text(
            "void *load_ptr(int size, void *data)\n{ return 0; }\n"
            "static int read_info(void *c)\n{ return 0; }\n"
            "int crop(void *im, int w)\n{ return 0; }\n")
        self.graph = harness.CallGraph([
            {"name": "load_ptr", "file": "lib/img.c", "line": 1, "signature": "void*(int,void*)",
             "calls": ["load_ctx"]},
            {"name": "load_ctx", "file": "lib/img.c", "line": 1, "signature": "void*(void*)",
             "calls": ["read_info"]},
            {"name": "read_info", "file": "lib/img.c", "line": 3, "signature": "int(void*)", "calls": []},
            {"name": "crop", "file": "lib/img.c", "line": 5, "signature": "int(void*,int)",
             "calls": ["smart_crop"]},
            {"name": "smart_crop", "file": "lib/img.c", "line": 5, "signature": "int(void*)", "calls": []},
        ])

    def tearDown(self):
        shutil.rmtree(self.src, ignore_errors=True)

    def test_generated_buffer_harness(self):
        plan = harness.plan(self.src, self.graph, "read_info")
        self.assertEqual((plan["kind"], plan["entry"]), ("generated", "load_ptr"))
        self.assertEqual(plan["chain"], ["load_ptr", "load_ctx", "read_info"])
        self.assertIn('#include "img.h"', plan["code"])
        self.assertIn("load_ptr((int)size, (void *)data)", plan["code"])

    def test_existing_harness_wins(self):
        (self.src / "fuzz").mkdir()
        (self.src / "fuzz" / "fuzz_img.c").write_text(
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)\n"
            "{ load_ptr((int)n, (void *)d); return 0; }\n")
        plan = harness.plan(self.src, self.graph, "read_info")
        self.assertEqual((plan["kind"], plan["file"]), ("existing", "fuzz/fuzz_img.c"))

    def test_harness_named_after_the_file_wins(self):
        (self.src / "fuzz").mkdir()
        entry = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)\n{ %s; return 0; }\n"
        (self.src / "fuzz" / "all_fuzzer.c").write_text(entry % "load_ptr((int)n, (void *)d)")
        (self.src / "fuzz" / "img_fuzzer.c").write_text(entry % "load_ptr((int)n, (void *)d)")
        plan = harness.plan(self.src, self.graph, "read_info")
        self.assertEqual(plan["file"], "fuzz/img_fuzzer.c")

    def test_static_functions_resolve_to_their_own_file(self):
        graph = harness.CallGraph([
            {"name": "decode", "file": "d.c", "calls": ["process"]},
            {"name": "process", "file": "c.c", "calls": ["compress_only"]},
            {"name": "process", "file": "d.c", "calls": ["decode_only"]},
            {"name": "compress_only", "file": "c.c", "calls": []},
            {"name": "decode_only", "file": "d.c", "calls": ["undefined_helper"]},
        ])
        self.assertIsNone(graph.path(["decode"], "compress_only"))
        self.assertEqual(graph.path(["decode"], "undefined_helper"),
                         ["decode", "process", "decode_only", "undefined_helper"])
        self.assertNotIn("compress_only", graph.reachable("decode"))

    def test_same_named_findings_go_to_their_files_harness(self):
        graph = harness.CallGraph([
            {"name": "open_a", "file": "a.c", "calls": ["scan_dir"]},
            {"name": "open_b", "file": "b.c", "calls": ["scan_dir"]},
            {"name": "scan_dir", "file": "a.c", "static": True, "calls": []},
            {"name": "scan_dir", "file": "b.c", "static": True, "calls": []},
        ])
        harnesses = [("fuzz/a_fuzzer.c", ["open_a"]), ("fuzz/b_fuzzer.c", ["open_b"])]
        self.assertEqual(harness.best_harness(graph, "scan_dir", harnesses, "b.c"),
                         ("fuzz/b_fuzzer.c", ["open_b", "scan_dir"]))
        self.assertIsNone(graph.path(["open_a"], "scan_dir", "b.c"))

    def test_static_functions_of_other_files_and_main_are_not_reached(self):
        graph = harness.CallGraph([
            {"name": "load", "file": "src/reader.c", "calls": [], "refs": ["color", "main"]},
            {"name": "color", "file": "examples/demo.c", "static": True, "calls": ["demo_only"]},
            {"name": "main", "file": "tools/convert.c", "calls": ["tool_only"]},
        ])
        self.assertEqual(graph.reachable("load"), {"load", "color"})  # color: defined nowhere it sees
        self.assertIsNone(graph.path(["load"], "demo_only"))
        self.assertIsNone(graph.path(["load"], "tool_only"))

    def test_no_buffer_entry_gives_a_skeleton(self):
        plan = harness.plan(self.src, self.graph, "smart_crop")
        self.assertEqual((plan["kind"], plan["entries"]), ("needed", ["smart_crop", "crop"]))
        self.assertIn("crop -> smart_crop", plan["code"])

    def test_lines_are_counted_as_compilers_do(self):
        code = (b"int one;\r\n\x0c\r\n/* \x0b \x1c \xc2\x85 */\r\n"
                b"int crop_ptr(int size, void *data)\r\n{ }\r\n")
        (self.src / "lib" / "feed.c").write_bytes(code)
        definition = {"name": "crop_ptr", "file": "lib/feed.c", "line": 4}
        lines = harness._lines(self.src / "lib" / "feed.c")
        self.assertEqual(lines[3], "int crop_ptr(int size, void *data)")
        self.assertEqual(harness.parameter_names(self.src, definition), ["size", "data"])

    def test_program_main(self):
        self.assertEqual(harness.plan(self.src, self.graph, "main")["kind"], "program")

    def test_buffer_signatures(self):
        self.assertTrue(harness.buffer_call("gdImagePtr(int,void*)"))
        self.assertTrue(harness.buffer_call("int(const uint8_t*,size_t)"))
        self.assertIsNone(harness.buffer_call("int(void*,int,int)"))
        self.assertTrue(harness.buffer_call("gdImagePtr(int,void*)", ["size", "data"]))
        self.assertIsNone(harness.buffer_call("int(void*,int)", ["im", "width"]))


    def test_uuencoded_test_files_are_seeds(self):
        text = b"begin 644 t.rar\n" + binascii.b2a_uu(b"Rar!\x1a\x07\x01\x00") + b"`\nend\n"
        (self.src / "lib" / "t.rar.uu").write_bytes(text)
        (self.src / "lib" / "t.txt").write_bytes(b"not a seed")
        n = harness.seeds(self.src, {"name": "x", "chain": ["read_format_rar5"]}, self.src / "out")
        self.assertEqual((n, [p.read_bytes() for p in (self.src / "out").iterdir()]),
                         (1, [b"Rar!\x1a\x07\x01\x00"]))

    def test_wrapper_harnesses_include_the_project_harness(self):
        (self.src / "fuzz").mkdir()
        (self.src / "fuzz" / "format_fuzzer.cc").write_text(
            'extern "C" int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)\n'
            "{ load_ptr((int)n, (void *)d); return 0; }\n")
        (self.src / "own").mkdir()
        for name in ("crop", "img"):
            (self.src / "own" / f"{name}.cc").write_text(
                f'#define FORMAT {name}\n#include "../fuzz/format_fuzzer.cc"\n')
        self.assertEqual(harness.harness_calls(self.src / "own" / "img.cc"), ["load_ptr"])
        written = [self.src / "own" / "crop.cc", self.src / "own" / "img.cc"]
        own, chain = verify.written_harness(written, "read_info", self.graph)  # in lib/img.c
        self.assertEqual((own.name, chain), ("img.cc", ["load_ptr", "load_ctx", "read_info"]))

    def test_hand_written_harness_declares_what_it_reaches(self):
        (self.src / "enc.c").write_text("/* callsite-hunter: reaches smart_crop\n   other_one */\n"
                                        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)"
                                        "\n{ return 0; }\n")
        own, chain = verify.written_harness([self.src / "enc.c"], "other_one", self.graph)
        self.assertEqual((own.name, chain), ("enc.c", ["enc", "other_one"]))

    def test_seed_suffixes(self):
        words = {"iso9660", "rar5", "7zip", "read", "png", "libjpeg"}
        self.assertEqual([s for s in ("iso", "rar", "7z", "re", "png", "zip", "h", "jpg") if
                          harness._suffix_matches(s, words)], ["iso", "rar", "7z", "png", "jpg"])

    def test_seeds_given_with_a_hand_written_harness(self):
        given = self.src / "given"
        given.mkdir()
        (given / "a.j2k").write_bytes(b"\xff\x4f")
        (self.src / "lib" / "sample.img").write_bytes(b"IMG")
        n = harness.seeds(self.src, {"name": "load_img"}, self.src / "out", given=given)
        self.assertEqual((n, [p.read_bytes() for p in (self.src / "out").iterdir()]), (1, [b"\xff\x4f"]))


    def test_one_hand_written_harness_serves_many_findings(self):
        entry = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n)\n{ %s; return 0; }\n"
        (self.src / "all.c").write_text(entry % "load_ptr((int)n, (void *)d)")
        (self.src / "crop.c").write_text(entry % "crop(0, (int)n)")
        written = [self.src / "all.c", self.src / "crop.c"]
        own, chain = verify.written_harness(written, "read_info", self.graph)
        self.assertEqual((own.name, chain), ("all.c", ["load_ptr", "load_ctx", "read_info"]))
        self.assertEqual(verify.written_harness(written, "smart_crop", self.graph)[0].name, "crop.c")
        self.assertEqual(verify.written_harness(written, "unknown", self.graph), (None, None))


class FailureTest(unittest.TestCase):
    def test_direction_of_older_patterns_is_read_from_the_condition(self):
        fail = {"exit": "return -1", "calls": []}
        old = {"operator": ">", "compared_to": {"kind": "expression", "text": "n"}, "on_failure": fail}
        self.assertEqual(probe.failure_test({**old, "condition": "(n > size_of(f))"})[0], "<")
        self.assertEqual(probe.failure_test({**old, "condition": "(size_of(f) > n)"})[0], ">")
        self.assertIsNone(probe.failure_test({**old, "condition": "(size_of(f) > m)"})[0])
        unknown = {**old, "condition": "(n > f())", "on_failure": {"exit": None}}
        self.assertIsNone(probe.failure_test(unknown)[0])
        leaves = {**unknown, "on_failure": {"exit": None, "calls": ["abort"]}}
        self.assertEqual(probe.failure_test(leaves)[0], "<")
        # with a polarity the stored direction is the failure's, whatever the text looks like
        self.assertEqual(probe.failure_test({**old, "polarity": "success", "condition": "(n > f())"})[0], ">")

    def test_value_that_reports_failure(self):
        def value(pattern, returned=()):
            return probe.failure_value(pattern["check"], returned)[0]
        self.assertEqual(value(check("==", "NULL")), "NULL")
        self.assertEqual(value(check("!")), "0")
        self.assertEqual(value(check("<", "0")), "-1")
        self.assertEqual(value(check("<", "0"), ["0", "-30"]), "-30")
        self.assertEqual(value(check("<", "1")), "0")
        self.assertEqual(value(check("!=", "OK"), ["OK", "ERR_READ"]), "ERR_READ")
        self.assertEqual(value(check("!=", kind="argument", index=1)), "0")
        self.assertIsNone(value(check("!=", "0")))        # nothing says which value is the failure
        self.assertIsNone(value(check(">", "256")))
        self.assertIsNone(value(check("==", "NULL", value="output")))

    def test_constants_the_callee_returns(self):
        root = csyntax.parse("int *f(int n)\n{ if (n) return (int *)NULL; if (n > 2) return -1; return n; }\n"
                             "int g(void) { return 7; }\n")
        self.assertEqual(probe.returned_constants(root, "f"), ["NULL", "-1"])


class ConditionTest(unittest.TestCase):
    """What a probe compares with, and what it leaves out."""

    def condition(self, body, pattern, callee="get", learned=True):
        code = "int get(int);\nint f(int size, int *out)\n{\n" + body + "\n}\n"
        root = csyntax.parse(code)
        line = next(i for i, text in enumerate(code.splitlines(), 1) if callee + "(" in text and i > 3)
        call = probe.find_call(root, line, callee, "")
        return probe.return_condition(call, pattern, {"learned_from": learned})

    def test_only_values_assigned_before_the_call(self):
        length = check("<", "length", "expression")
        for body, usable in [
                ("int length; int r = get(1);\nlength = 4; return r + length;", False),
                ("int length = 4; int r = get(1);\nreturn r + length;", True),
                ("int length;\nif (size) length = 1; else length = 2;\nreturn get(length);", True),
                ("int length;\nif (size) length = 1;\nreturn get(length);", False),
                ("int length;\nif (size) length = 1; else return 0;\nreturn get(length);", True),
                ("int length;\nread_it(&length);\nreturn get(length);", False),
                ("int length;\nwhile (size--) length = 1;\nreturn get(length);", False),
                ("int length;\nif (size) goto end;\nlength = 1;\nend:\nreturn get(length);", False),
                ("int length;\nif (size && (length = 3)) size = 0;\nreturn get(length);", False),
                ("int length; length = 4;\n{ int length; size = get(length); }\nreturn size;", False),
                ("int length;\nswitch (size) {\ncase 1: length = 1; break;\n"
                 "case 2: return get(length); }", False),
        ]:
            self.assertEqual(bool(self.condition(body, length)["condition"]), usable, body)
        self.assertTrue(self.condition("return get(1);", check("<", "size", "expression"))["condition"])

    def test_same_name_in_another_function_is_an_assumption(self):
        pattern = check("<", "size", "expression")
        self.assertNotIn("assumes", self.condition("return get(1);", pattern))
        self.assertEqual(len(self.condition("return get(1);", pattern, learned=False)["assumes"]), 1)

    def test_what_the_code_rejects_itself(self):
        pattern = check("<", "1")
        for body, own in [
                ("if (get(1) < 0) return 1;\nreturn 0;", "csh_r < 0"),
                ("int r = get(1);\nif (r < 0) return 1;\nreturn 0;", "csh_r < 0"),
                ("int r;\nif ((r = get(1)) < 0 || !out) return 1;\nreturn r;", "csh_r < 0"),
                ("if (out && get(1) < 0) return 1;\nreturn 0;", None),
                ("while (get(1) > 0) size++;\nreturn 0;", "!(csh_r > 0)"),
                ("if (get(1) > 0) size++;\nreturn 0;", None),   # goes on either way
                ("if (get(1) > 0) size++; else return 1;\nreturn 0;", "!(csh_r > 0)"),
                ("int r = get(1);\nsize += r;\nif (r < 0) return 1;\nreturn 0;", None),  # used first
        ]:
            self.assertEqual(self.condition(body, pattern).get("own_check"), own, body)


@unittest.skipUnless(CC, "no C compiler")
class RunProbeTest(unittest.TestCase):
    """Compile and run small programs with probes; main's arguments are numbers."""

    def run_code(self, code, sites, *args, env=None, **kw):
        text, self.records = instrumented(code, sites, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x.c").write_text(text)
            shutil.copy(probe.PROBE_HEADER, tmp)
            subprocess.run([CC, "-w", "-o", f"{tmp}/x", f"{tmp}/x.c"], check=True)
            result = subprocess.run([f"{tmp}/x", *map(str, args)], capture_output=True, text=True,
                                    env={**os.environ, "CSH_MODE": "log", **(env or {})})
        return set(re.findall(r"^CSH (?:hit|reach|fault) \S+$", result.stderr, re.M)), result

    SIZES = ("#include <stdlib.h>\n#include <stdio.h>\ntypedef unsigned int dim;\n"
             "void take(dim n) { printf(\"%u\\n\", n); }\n"
             "int main(int c, char **v) { long w = atol(v[1]), h = atol(v[2]);\n%s\nreturn 0; }\n")
    PRODUCT = [{"type": "II", "critical_args": [{"index": 0, "shape": ["*"]}]}]

    def test_product_cut_by_a_cast(self):
        code = self.SIZES.replace("%s", "take((dim)(w * h));")
        self.assertEqual(self.run_code(code, [(1, 6, "take", self.PRODUCT)], 3, 5)[0], {"CSH reach 1"})
        said, result = self.run_code(code, [(1, 6, "take", self.PRODUCT)], 65536, 65537)
        self.assertEqual((said, result.stdout), ({"CSH reach 1", "CSH hit 1.0"}, "65536\n"))

    def test_product_divided_before_the_cut_still_fits(self):
        code = self.SIZES.replace("%s", "take((dim)(w * h / 65536));")
        said, _ = self.run_code(code, [(1, 6, "take", self.PRODUCT)], 65536, 65537)
        self.assertEqual(said, {"CSH reach 1"})

    def test_product_cut_by_the_parameter_or_an_assignment(self):
        code = self.SIZES.replace("%s", "take(w * h);")
        sites = [(1, 6, "take", self.PRODUCT)]
        self.assertEqual(self.run_code(code, sites, 65536, 65537)[0], {"CSH reach 1"})  # type not known
        self.assertIn("CSH hit 1.0", self.run_code(code, sites, 65536, 65537,
                                                   signatures={"take": "void(unsigned int)"})[0])
        code = self.SIZES.replace("%s", "dim n; take(n = w * h);")
        self.assertIn("CSH hit 1.0", self.run_code(code, sites, 65536, 65537)[0])

    def test_floating_point_products_are_not_tested(self):
        code = self.SIZES.replace("%s", "double s = 1; take((dim)(w * s));")
        _, records = instrumented(code, [(1, 6, "take", self.PRODUCT)])
        self.assertIsNone(records[0]["condition"])
        self.assertIn("floating", records[0]["conditions"][0]["reason"])

    def test_every_pattern_of_a_finding_has_its_own_condition(self):
        code = ("#include <stdlib.h>\nint get(int n) { return n; }\n"
                "int main(int c, char **v)\n{ int r = get(atoi(v[1])); return r > 9; }\n")
        patterns = [check("<", "0"), check(">", "limit", "expression"), check("==", "7")]
        said, _ = self.run_code(code, [(1, 4, "get", patterns)], 7)
        self.assertEqual(said, {"CSH reach 1", "CSH hit 1.2"})
        conditions = self.records[0]["conditions"]
        self.assertEqual([bool(c["condition"]) for c in conditions], [True, False, True])
        self.assertIn("limit", conditions[1]["reason"])

    def test_required_argument_values(self):
        code = ("#include <stdlib.h>\nvoid put(char *b, int n) { }\n"
                "int main(int c, char **v)\n{ char b[8]; int n = atoi(v[1]);\n  put(b, n); return 0; }\n")
        pattern = {"type": "II", "critical_args": [{"index": 1, "shape": []}], "guard": {"requires": [
            {"index": 1, "operator": "<", "bound": {"kind": "constant", "text": "0", "index": None}}]}}
        self.assertEqual(self.run_code(code, [(1, 5, "put", [pattern])], 3)[0], {"CSH reach 1"})
        self.assertEqual(self.run_code(code, [(1, 5, "put", [pattern])], -3)[0],
                         {"CSH reach 1", "CSH hit 1.0"})
        del pattern["guard"]["requires"]
        _, records = instrumented(code, [(1, 5, "put", [pattern])])
        self.assertIsNone(records[0]["condition"])

    def test_nested_calls_and_line_numbers(self):
        code = ("#include <stdio.h>\nint in(int a) { return a; }\nint add(int a, int b) { return a + b; }\n"
                "int main(void)\n{ int r = add(in(\n    2), /* two */\n    3);\n"
                '  printf("%d %d\\n", r, __LINE__); return 0; }\n')
        sites = [(1, 5, "in", [check("==", "2")]), (2, 5, "add", [check("==", "5")])]
        said, result = self.run_code(code, sites)
        self.assertEqual(said, {"CSH reach 1", "CSH hit 1.0", "CSH reach 2", "CSH hit 2.0"})
        self.assertEqual(result.stdout, "5 8\n")

    def test_call_that_returns_nothing(self):
        code = ("void get(int *n) { *n = 300; }\nint main(void)\n{ int n = 0;\n  get(&n);\n  return 0; }\n")
        said, _ = self.run_code(code, [(1, 4, "get", [check(">", "256", value="output")])])
        self.assertEqual(said, {"CSH reach 1", "CSH hit 1.0"})

    def test_bytes_that_are_not_utf8_are_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.c"
            path.write_bytes(b'int g(int);\nint f(void) { char *s = "\xe9\xe8"; return g(1); }\n')
            probe.instrument(path, [(1, {"file": "x.c", "line": 2, "callee": "g", "code": ""},
                                     [check("<", "0")])])
            self.assertIn(b'"\xe9\xe8"; return __extension__(', path.read_bytes())

    FAULT = ("#include <stdio.h>\nint calls;\nint *make(int *p) { calls++; return p; }\nint main(void)\n"
             "{ int x = 1, bad = 0, i; for (i = 0; i < 3; i++) {\n  int *p = make(&x);\n  bad += !p; }\n"
             "  int *q = make(&x); printf(\"%d %d %d\\n\", bad, calls, !q); return 0; }\n")

    def test_injected_failure_happens_once_at_one_site(self):
        sites = [(5, 6, "make", [check("==", "NULL")])]
        said, result = self.run_code(self.FAULT, sites, faults={5: "NULL"}, env={"CSH_FAULT": "5"})
        self.assertIn("CSH fault 5", said)
        self.assertEqual(result.stdout, "1 3 0\n")   # one of four calls failed, and did not run
        for env in ({}, {"CSH_FAULT": "6"}):         # the control, and another finding's failure
            said, result = self.run_code(self.FAULT, sites, faults={5: "NULL"}, env=env)
            self.assertEqual((said, result.stdout), ({"CSH reach 5"}, "0 4 0\n"))

    def test_builds_without_a_failure_value_cannot_inject(self):
        text, _ = instrumented(self.FAULT, [(5, 6, "make", [check("==", "NULL")])])
        self.assertNotIn("csh_fault", text)


class ChooseTest(unittest.TestCase):
    def target(self, *ranks):
        return {"finding": 1, "candidates": [
            {"harness": name, "plan": "existing", "chain": [], "rank": rank} for name, rank in ranks]}

    def choose(self, target, seeds, reached=None, **kw):
        c = verify.choose(target, {c["harness"] for c in target["candidates"]}, seeds, reached or {}, **kw)
        return c and (c["harness"], c["choice"])

    def test_order(self):
        target = self.target(("a", [1, 2]), ("b", [1, 2]), ("c", [1, 3]))
        self.assertEqual(self.choose(target, {}, {"c": {1}}), ("c", "its seeds run the call"))
        self.assertEqual(self.choose(target, {"a": 1, "b": 5, "c": 9}), ("b", "best match"))
        self.assertEqual(self.choose(target, {"a": 1, "b": 1}, chosen={"b": True}), ("b", "best match"))
        self.assertEqual(self.choose(target, {"a": 1, "b": 1}), ("a", "tie between 2 harnesses"))
        self.assertEqual(self.choose(target, {}, exclude={"a", "b"}), ("c", "best match"))
        self.assertIsNone(self.choose(target, {}, exclude={"a", "b", "c"}))

    def test_second_harness_when_the_first_never_reaches(self):
        targets = [{**self.target(("a", [1]), ("b", [2])), "finding": 1},
                   {**self.target(("a", [1]), ("b", [2])), "finding": 2}]
        runs = []

        def replay(out, name, inputs, log_path, jobs, folder="replay", fault=None):
            seen = {1} if name == "a" else {1, 2}
            return [{"input": "i", "reach": set() if folder == "seed-replay" else seen, "hit": set()}]
        saved = {n: getattr(fuzz, n) for n in ("replay", "fuzz", "seed_inputs", "fuzzed_inputs")}
        try:
            fuzz.replay, fuzz.fuzz = replay, lambda out, name, *a, **k: runs.append(name)
            fuzz.seed_inputs = fuzz.fuzzed_inputs = lambda out, name: []
            verify.fuzz_rounds(None, targets, {"a", "b"}, {"a": 1, "b": 1}, 1, 1, None)
        finally:
            for name, function in saved.items():
                setattr(fuzz, name, function)
        self.assertEqual(runs, ["a", "b"])
        self.assertEqual({t["finding"]: t["harness"] for t in targets}, {1: "a", 2: "b"})
        self.assertEqual([len(t["tried"]) for t in targets], [1, 2])

    def test_harnesses_with_the_same_file_name(self):
        names = {}
        self.assertEqual([verify._unique("fuzz", s, names) for s in ("a/fuzz.c", "b/fuzz.c", "a/fuzz.c")],
                         ["fuzz", "fuzz_2", "fuzz"])


class SeedTest(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp())
        (self.out / "src").mkdir()
        self.targets = [{"finding": 1, "candidates": [{"harness": "own_x", "chain": ["f"]}]}]

    def tearDown(self):
        shutil.rmtree(self.out)

    def collect(self, empty_seed):
        with self.assertLogs("callsite_hunter.verify", "WARNING") as logs:
            counts = verify.collect_seeds(self.out, self.targets, {"own_x": "harnesses/x.c"}, empty_seed)
        return counts, logs.output[0], [p.read_bytes() for p in (self.out / "seeds" / "own_x").iterdir()]

    def test_no_seeds_is_reported_and_refused(self):
        counts, message, files = self.collect(False)
        self.assertEqual((counts, files), ({"own_x": 0}, []))
        self.assertIn("not used", message)
        verify._not_fuzzed(self.targets[0], counts, False, self.out)
        self.assertEqual(self.targets[0]["verdict"], "no-seeds")

    def test_zero_bytes_only_when_asked(self):
        counts, message, files = self.collect(True)
        self.assertEqual((counts, files), ({"own_x": 0}, [b"\0" * 64]))
        self.assertIn("as asked", message)

    def test_an_earlier_empty_seed_is_not_a_real_one(self):
        self.collect(True)
        given = self.out / "harnesses" / "x.seeds"
        given.mkdir(parents=True)
        (given / "zero").write_bytes(b"\0" * 64)
        self.assertEqual(self.collect(False)[2], [])


SOURCE = """struct page { int width; };
struct page *clone(void);
void show(struct page *p);
void other(void);
int f(int again)
{
  struct page *p = clone();
  other();
  p->width = 1;
  show(p);
  p = 0;
  p->width = 2;
  return 0;
}
"""


class JudgeTest(unittest.TestCase):
    def setUp(self):
        self.src = Path(tempfile.mkdtemp())
        (self.src / "x.c").write_text(SOURCE)

    def tearDown(self):
        shutil.rmtree(self.src)

    def target(self, kind="I", condition="!csh_r"):
        finding = {"file": "x.c", "line": 7, "callee": "clone", "code": "clone()"}
        target = {"finding": 1, "file": "x.c", "line": 7, "type": kind, "tried": [{"harness": "h"}],
                  "probe": {"conditions": [{"pattern": "p", "condition": condition}]}}
        verify.locate(target, finding, [], self.src)
        return target

    def record(self, hit=True, frames=(), origins=(), kind="AddressSanitizer: SEGV", error=True, reach=True):
        hits, reached = ([(1, 0)] if hit else []), ([1] if reach else [])
        return {"input": "i", "status": 134 if error else 0, "reach": set(reached), "hit": set(hits),
                "error": {"kind": kind, "after_hits": hits, "after_reach": reached,
                          "frames": [("fn", w) for w in frames],
                          "origins": [[("fn", w) for w in o] for o in origins]} if error else None}

    def verdict(self, target, *records):
        verify.judge(target, {"h": list(records)}, self.src, self.src)
        return target["verdict"]

    def test_verdicts_say_only_what_was_tested(self):
        clean = {"error": False}
        self.assertEqual(self.verdict(self.target(), self.record(hit=False, **clean)), "reached")
        self.assertEqual(self.verdict(self.target(condition=None), self.record(hit=False, **clean)),
                         "reached-untested")
        self.assertEqual(self.verdict(self.target(), self.record(**clean)), "condition-hit")
        self.assertEqual(self.verdict(self.target(), self.record(hit=False, reach=False, **clean)),
                         "not-reached")
        target = self.target()
        target["probe"]["error"] = "no call of clone at line 7"
        self.assertEqual(self.verdict(target, self.record(hit=False, reach=False, **clean)), "no-probe")
        for verdict in ("reached", "reached-untested", "condition-hit", "not-reached", "no-probe",
                        "no-seeds", "no-harness", "memory-error"):
            self.assertIn(verdict, VERDICT_TEXT)

    def test_error_that_uses_the_result(self):
        where = "/work/src/x.c:%d:3"
        for line, connected in ((9, True), (10, True), (8, False), (12, False)):  # 12: a new value
            target = self.target()
            self.verdict(target, self.record(frames=["/work/src/y.c:3:1", where % line]))
            self.assertEqual(target["verdict"], "memory-error" if connected else "condition-hit", line)
        self.assertEqual(self.verdict(self.target(), self.record(hit=False, frames=[where % 9])), "reached")

    def test_error_inside_the_call(self):
        inside = {"frames": ["/work/src/y.c:3:1", "/work/src/x.c:7:20"], "hit": False}
        self.assertEqual(self.verdict(self.target("II", None), self.record(**inside)), "memory-error")
        # an unchecked result is not what makes the call itself crash
        self.assertEqual(self.verdict(self.target("I", None), self.record(**inside)), "reached-untested")

    def test_error_in_memory_the_call_allocated(self):
        record = self.record(frames=["/work/src/y.c:3:1"],
                             origins=[["/work/src/z.c:1:1", "/work/src/x.c:7:9"]])
        target = self.target("II")
        self.assertEqual(self.verdict(target, record), "memory-error")
        self.assertEqual(target["errors"][0]["connection"], "the call allocated or freed the memory")

    def test_unconnected_errors_are_listed_apart(self):
        record = self.record(frames=["/work/src/y.c:3:1"])
        credited = verify.judge(self.target(), {"h": [record]}, self.src, self.src)
        other = verify.other_errors({"h": [record]}, credited, self.src)
        self.assertEqual([(e["where"], e["after_findings"]) for e in other], [("fn /work/src/y.c:3:1", [1])])

    def test_injected_failure_needs_a_clean_control(self):
        crash = {**self.record(hit=False, frames=["/work/src/x.c:9:3"]), "fault": True}
        far = {**self.record(hit=False, frames=["/work/src/y.c:9:3"]), "fault": True}
        quiet = {**self.record(hit=False, error=False), "fault": True}
        control = {**quiet, "fault": False}
        for before, after, result in ((control, crash, "error"), (control, quiet, "no-error"),
                                      (control, far, "separate-error"), (crash, crash, "inconclusive"),
                                      (control, control, "inconclusive")):
            target = {**self.target(), "injected": {}, "verdict": "reached"}
            verify.judge_fault(target, "h", [before], [after], self.src)
            self.assertEqual(target["injected"]["result"], result)
            self.assertTrue(target["injected"]["note"].startswith("under injected fault"))
            self.assertEqual(target["verdict"], "reached")   # never changed by a fault


class MemoryTest(unittest.TestCase):
    def test_fuzzers_share_the_container(self):
        total = fuzz.container_memory_mb()
        self.assertLessEqual(total, 8192)
        self.assertLessEqual(fuzz.instance_memory_mb(4) * 4, total)


class ReplayTest(unittest.TestCase):
    def test_same_options_as_fuzzing(self):
        def options(script):
            return re.findall(r"ASAN_OPTIONS=(\S+) UBSAN_OPTIONS=(\S+)", script)
        for jobs in (1, 4):
            fuzzing = set(options(fuzz.fuzz_script("h", 60, jobs)))
            plain, symbols = options(fuzz.replay_script("h", jobs))
            self.assertEqual(fuzzing, {plain})
            self.assertIn(f"malloc_limit_mb={fuzz.instance_memory_mb(jobs)}", plain[0])
            # the second run of a failing input only adds readable reports
            self.assertEqual(symbols, (plain[0].replace("symbolize=0", "symbolize=1"),
                                       plain[1] + ":print_stacktrace=1"))

    def test_saved_crashes_that_do_not_reproduce(self):
        crash, queue = "out/h/main/crashes/id:000000,sig:13", "out/h/main/queue/id:000000"
        logs = [f"CSH exit 0\n{crash}\n", f"CSH exit 124\n{crash}\n", f"Execution successful.\n{crash}\n",
                f"something\n{crash}\n", f"CSH exit 0\n{queue}\n", f"CSH exit 134\n{crash}\n"]
        found = fuzz.unreproduced("h", [fuzz.read_log(text) for text in logs])
        self.assertEqual([(m["signal"], m["status"]) for m in found],
                         [(13, 0), (13, 124), (13, 0), (13, None)])
        killed = fuzz.read_log(f"CSH reach 1\nCSH exit 141\n{crash}\n")
        self.assertEqual(killed["error"]["kind"], "killed by signal 13, no sanitizer report")

    def test_probe_and_sanitizer_messages(self):
        out = Path(tempfile.mkdtemp())
        folder = out / "replay" / "h"
        folder.mkdir(parents=True)
        (folder / "1.log").write_text("CSH reach 1\nCSH exit 0\nout/h/main/queue/id:000000\n")
        (folder / "2.log").write_text(
            "CSH reach 1\nCSH hit 1.2\n==12==ERROR: AddressSanitizer: heap-buffer-overflow on address\n"
            "    #0 0x5555 in __asan_memcpy compiler-rt/asan.cpp:1\n"
            "    #1 0x5556 in parse_chunk(int, char*) /work/src/lib/decoder.c:812:5\n"
            "    #2 0x5557 in LLVMFuzzerTestOneInput /work/src/tests/f.c:6:3\n"
            "    #3 0x5557 in main (/work/bin/h+0x12) (BuildId: ab12)\n\n"
            "0x602 is located 0 bytes after 4-byte region\nallocated by thread T0 here:\n"
            "    #0 0x5555 in malloc compiler-rt/asan_malloc.cpp:1\n"
            "    #1 0x5556 in new_chunk /work/src/lib/decoder.c:80:5\n"
            "CSH exit 134\nout/h/main/crashes/id:000001\n")
        (folder / "3.log").write_text("==9==ERROR: AddressSanitizer: out of memory: allocator is trying\n"
                                      "out/h/main/queue/id:000003\n")
        (folder / "10.log").write_text("CSH hit 4\n"
                                       "/work/src/a.c:5:7: runtime error: signed integer overflow\n"
                                       "out/h/main/queue/id:000002\n")
        records = fuzz.read_replay(out, "h")
        shutil.rmtree(out)
        self.assertEqual([r["input"][-9:] for r in records], ["id:000000", "id:000001", "id:000003",
                                                                  "id:000002"])
        self.assertEqual((records[0]["reach"], records[0]["hit"], records[0]["error"]), ({1}, set(), None))
        error = records[1]["error"]
        self.assertEqual(error["kind"], "AddressSanitizer: heap-buffer-overflow")
        self.assertEqual(error["frames"], [("parse_chunk(int, char*)", "/work/src/lib/decoder.c:812:5")])
        self.assertEqual(error["origins"][0][-1], ("new_chunk", "/work/src/lib/decoder.c:80:5"))
        self.assertEqual((error["after_reach"], error["after_hits"]), ([1], [(1, 2)]))
        self.assertEqual(records[2]["error"]["kind"], "AddressSanitizer: out of memory")
        self.assertEqual(records[3]["error"]["kind"], "UBSan: signed integer overflow")
        self.assertEqual(records[3]["hit"], {(4, 0)})  # logs of older versions have no condition number


if __name__ == "__main__":
    unittest.main()
