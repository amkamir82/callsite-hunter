"""Stage 5 pieces that run without Docker: probes (compiled with the host's C compiler and run),
harness planning on a small call graph, and reading replay logs."""

import binascii
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import csyntax, fuzz, harness, probe, verify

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

SITES = [
    (1, {"file": "p.c", "line": 7, "callee": "get", "code": "get(b, 24, 0)",
         "check": {"condition": "!get(b, 24, 0)", "operator": "!"}},
     {"type": "I", "check": {"value": {"kind": "return"}, "operator": "!=",
                             "compared_to": {"kind": "argument", "index": 1, "text": "size"}}}),
    (2, {"file": "p.c", "line": 8, "callee": "get_word", "code": "get_word(&n, 0)"},
     {"type": "I", "check": {"value": {"kind": "output", "index": 0}, "operator": ">",
                             "compared_to": {"kind": "expression", "text": "256"}}}),
    (3, {"file": "p.c", "line": 10, "callee": "sscanf", "code": 'sscanf(s, "%d %d %d %d", &r, &g, &b, &a)',
         "check": {"condition": 'sscanf(s, "%d %d %d %d", &r, &g, &b, &a) < 3', "operator": "<"}},
     {"type": "I", "check": {"value": {"kind": "return"}, "operator": "!=",
                             "compared_to": {"kind": "constant", "text": "1"}}}),
    (4, {"file": "p.c", "line": 12, "callee": "alloc",
         "code": "alloc((size_t)w * (size_t)h * sizeof(double))"},
     {"type": "II", "critical_args": [{"index": 0, "shape": ["*"], "factors": 2}]}),
]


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
        reach = {int(w) for w in result.stderr.split() if w.isdigit()} if "reach" in result.stderr else set()
        hits = {int(line.split()[2]) for line in result.stderr.splitlines() if line.startswith("CSH hit")}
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
        pattern = {"check": {"operator": ">", "compared_to": {"kind": "expression", "text": "length"}}}
        self.assertEqual(probe.return_probe(call, pattern, {}, 1)[1], None)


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


class JudgeTest(unittest.TestCase):
    def test_reach_only_error_must_be_inside_the_call(self):
        from callsite_hunter import verify
        target = {"file": "lib/dec.c", "line": 40, "probe": {"kind": "reach", "condition": None}}
        inside = {"kind": "overflow", "after_hits": [], "frames": [
            ["inner", "/work/src/lib/math.c:9:3"], ["decode", "/work/src/lib/dec.c:40:5"]]}
        later = {"kind": "overflow", "after_hits": [], "frames": [
            ["inner", "/work/src/lib/math.c:9:3"], ["decode", "/work/src/lib/dec.c:55:5"]]}
        self.assertTrue(verify._inside(inside, target))
        self.assertFalse(verify._inside(later, target))


class MemoryTest(unittest.TestCase):
    def test_fuzzers_share_the_container(self):
        total = fuzz.container_memory_mb()
        self.assertLessEqual(total, 8192)
        self.assertLessEqual(fuzz.instance_memory_mb(4) * 4, total)


class ReplayTest(unittest.TestCase):
    def test_probe_and_sanitizer_messages(self):
        out = Path(tempfile.mkdtemp())
        folder = out / "replay" / "h"
        folder.mkdir(parents=True)
        (folder / "1.log").write_text("CSH reach 1\nout/h/main/queue/id:000000\n")
        (folder / "2.log").write_text(
            "CSH reach 1\nCSH hit 1\n==12==ERROR: AddressSanitizer: heap-buffer-overflow on address\n"
            "    #0 0x5555 in __asan_memcpy compiler-rt/asan.cpp:1\n"
            "    #1 0x5556 in parse_chunk /work/src/lib/decoder.c:812:5\n"
            "    #2 0x5557 in LLVMFuzzerTestOneInput /work/src/tests/f.c:6:3\n"
            "out/h/main/crashes/id:000001\n")
        (folder / "3.log").write_text("==9==ERROR: AddressSanitizer: out of memory: allocator is trying\n"
                                      "out/h/main/queue/id:000003\n")
        (folder / "10.log").write_text("/work/src/a.c:5:7: runtime error: signed integer overflow\n"
                                       "out/h/main/queue/id:000002\n")
        records = fuzz.read_replay(out, "h")
        shutil.rmtree(out)
        self.assertEqual([r["input"][-9:] for r in records], ["id:000000", "id:000001", "id:000003",
                                                                  "id:000002"])
        self.assertEqual((records[0]["reach"], records[0]["hit"], records[0]["error"]), ({1}, set(), None))
        error = records[1]["error"]
        self.assertEqual(error["kind"], "AddressSanitizer: heap-buffer-overflow")
        self.assertEqual(error["frames"][0], ("parse_chunk", "/work/src/lib/decoder.c:812:5"))
        self.assertEqual(error["after_hits"], [1])
        self.assertEqual(records[2]["error"]["kind"], "AddressSanitizer: out of memory")
        self.assertEqual(records[3]["error"]["kind"], "UBSan: signed integer overflow")


if __name__ == "__main__":
    unittest.main()
