import tempfile
import unittest
from pathlib import Path

from callsite_hunter import csyntax
from callsite_hunter.select import FunctionFix


def fix(pre_body, post_body):
    return FunctionFix(f"int f(void)\n{{\n{pre_body}\n}}\n", f"int f(void)\n{{\n{post_body}\n}}\n")


class TypeOneTest(unittest.TestCase):
    def test_return_compared_with_an_argument(self):
        # CVE-2016-6132 (libgd), figure 2 of the SimCall paper
        [p] = fix("gdGetBuf(buf, size, ctx);\nuse(buf);",
                  "if (gdGetBuf(buf, size, ctx) != size) {\n gd_error(\"eof\");\n gdFree(buf);\n"
                  " return -1;\n}\nuse(buf);").type_one()
        self.assertEqual(p["callee"], "gdGetBuf")
        self.assertEqual(p["check"]["operator"], "!=")
        self.assertEqual(p["check"]["compared_to"], {"kind": "argument", "index": 1, "text": "size"})
        self.assertEqual(p["check"]["on_failure"], {"exit": "return -1", "calls": ["gd_error", "gdFree"]})

    def test_return_compared_with_a_constant(self):
        [p] = fix('sscanf(h, "%x", &b);', 'if (sscanf(h, "%x", &b) != 1) return 0;').type_one()
        self.assertEqual(p["check"]["compared_to"], {"kind": "constant", "text": "1"})

    def test_result_variable_checked_later(self):
        [p] = fix("int r;\nr = read_block(s, n);\nuse(s);",
                  "int r;\nr = read_block(s, n);\nif (r < 0)\n goto fail;\nuse(s);").type_one()
        check = p["check"]
        self.assertEqual((p["callee"], check["variable"], check["operator"]), ("read_block", "r", "<"))
        self.assertEqual(p["check"]["compared_to"]["kind"], "constant")
        self.assertEqual(p["check"]["on_failure"]["exit"], "goto fail")

    def test_negation(self):
        [p] = fix("p = lookup(k);\nuse(p);", "p = lookup(k);\nif (!p) return -1;\nuse(p);").type_one()
        self.assertEqual((p["check"]["operator"], p["check"]["compared_to"]), ("!", None))

    def test_call_added_by_the_fix_is_out_of_scope(self):
        self.assertEqual(fix("use(x);", "if (validate(x) != 0) return -1;\nuse(x);").type_one(), [])

    def test_prototype_change_is_out_of_scope(self):
        self.assertEqual(fix("read_it(buf);", "if (read_it(buf, len) < 0) return -1;").type_one(), [])

    def test_already_checked_is_out_of_scope(self):
        patterns = fix("if (overflow2(a, b)) err = 1;", "if (overflow2(a, b)) return NULL;").type_one()
        self.assertEqual(patterns, [])


class OutputArgumentTest(unittest.TestCase):
    def test_value_written_through_address(self):
        # CVE-2016-3074 (libgd)
        [p] = fix("if (gdGetInt(&idx.size, in) != 1) goto fail;\nuse(idx.size);",
                  "if (gdGetInt(&idx.size, in) != 1) goto fail;\nif (idx.size < 0)\n goto fail;\n"
                  "use(idx.size);").type_one()
        self.assertEqual((p["callee"], p["check"]["value"]), ("gdGetInt", {"kind": "output", "index": 0}))
        self.assertEqual((p["check"]["operator"], p["check"]["compared_to"]["text"]), ("<", "0"))

    def test_output_parameter_passed_on(self):
        # CVE-2016-10168 (libgd): ncx is the caller's own output parameter
        fixed = FunctionFix(
            "int h(int *ncx, void *in)\n{\n gdGetWord(ncx, in);\n use(*ncx);\n}\n",
            "int h(int *ncx, void *in)\n{\n gdGetWord(ncx, in);\n if (*ncx <= 0) goto fail1;\n"
            " use(*ncx);\n}\n")
        [p] = fixed.type_one()
        self.assertEqual((p["callee"], p["check"]["value"]["kind"]), ("gdGetWord", "output"))

    def test_local_pointer_is_not_an_output(self):
        patterns = fix("char *next = s;\nstep(next, &ch);\nuse(next);",
                       "char *next = s;\nstep(next, &ch);\nif (*next) next++;\nuse(next);").type_one()
        self.assertEqual(patterns, [])

    def test_value_assigned_in_between(self):
        self.assertEqual(fix("get(&n, in);\nn = 5;\nuse(n);",
                             "get(&n, in);\nn = 5;\nif (n < 0) return;\nuse(n);").type_one(), [])


class TypeTwoTest(unittest.TestCase):
    def test_enclosing_guard(self):
        # CVE-2011-3895 (FFmpeg), figure 3 of the SimCall paper
        [p] = fix("ret = vorbis_residue_decode(vc, residue, ch, do_not_decode, ch_res_ptr, vlen, ch_left);",
                  "if (ch) {\n ret = vorbis_residue_decode(vc, residue, ch, do_not_decode,"
                  " ch_res_ptr, vlen, ch_left);\n}").type_two()
        self.assertEqual(p["callee"], "vorbis_residue_decode")
        self.assertEqual(p["guard"]["kind"], "enclosing")
        self.assertEqual(p["critical_args"], [{"index": 2, "checked": ["ch"], "shape": []}])

    def test_early_exit_guard(self):
        [p] = fix("gdColorMatch(im, color, px, t);",
                  "if (color < 0 || (!gdImageTrueColor(im) && color >= gdImageColorsTotal(im))) {\n"
                  " return NULL;\n}\ngdColorMatch(im, color, px, t);").type_two()
        self.assertEqual(p["guard"]["kind"], "early-exit")
        self.assertEqual(p["guard"]["on_failure"]["exit"], "return NULL")
        # im is only used to ask a property (gdImageTrueColor), so it isn't a checked argument
        self.assertEqual(p["critical_args"], [{"index": 1, "checked": ["color"], "shape": []}])

    def test_predicate_call_checks_its_arguments(self):
        [p] = fix("buf = gdMalloc(gdImageSX(im) * 4);",
                  "if (overflow2(gdImageSX(im), 4)) return;\nbuf = gdMalloc(gdImageSX(im) * 4);").type_two()
        self.assertEqual(p["critical_args"], [{"index": 0, "checked": ["gdImageSX(im)"], "shape": ["*"],
                                                 "factors": 1}])

    def test_only_newly_checked_terms_count(self):
        # CVE-2016-9933: `border < 0` was already checked, the fix adds `color < 0`
        patterns = fix("if (border < 0) return;\nset_pixel(im, x, border);\nset_pixel(im, x, color);",
                       "if (border < 0 || color < 0) return;\nset_pixel(im, x, border);\n"
                       "set_pixel(im, x, color);").type_two()
        self.assertEqual([p["call"]["text"] for p in patterns], ["set_pixel(im, x, color)"])

    def test_calls_before_the_guard_are_not_protected(self):
        self.assertEqual(fix("use(n);\ncopy(dst, n);", "use(n);\nif (n > MAX) return -1;\ncopy(dst, n);")
                         .type_two()[0]["callee"], "copy")

    def test_null_check_is_not_an_argument_rule(self):
        # CVE-2016-8689 (libarchive): `p != NULL` is about p itself, not about memset's argument
        self.assertEqual(fix("memset(h->bools, 1, n);",
                             "if (h->bools != NULL) return -1;\nmemset(h->bools, 1, n);").type_two(), [])

    def test_arithmetic_result_is_not_a_contract(self):
        # CVE-2016-5157 (openjpeg): checking a min() result checks that site's arithmetic
        self.assertEqual(fix("w = uint_min(a, b);\nuse(w);",
                             "w = uint_min(a, b);\nif (w == 0) return 0;\nuse(w);").type_one(), [])
        for name in ("opj_uint_min", "MagickMax", "opj_int_ceildiv", "fabs", "int_floordivpow2"):
            self.assertTrue(csyntax.is_arithmetic(name), name)
        for name in ("read_ahead", "GetBlobSize", "exif_get_long", "admin_check", "submit"):
            self.assertFalse(csyntax.is_arithmetic(name), name)

    def test_casted_null_check(self):
        self.assertEqual(fix("q = DestroyInfo(q);",
                             "if (q == (Info *) NULL) return NULL;\nq = DestroyInfo(q);").type_two(), [])

    def test_logging_is_not_a_sink(self):
        # CVE-2018-16645 (ImageMagick): the fix bounds n; logging n is not what it protects
        patterns = fix('LogEvent(Coder, "colors: %u", n);\nbuf = AcquireMemory(n, 4);',
                       'if (n > size) return NULL;\nLogEvent(Coder, "colors: %u", n);\n'
                       'buf = AcquireMemory(n, 4);').type_two()
        self.assertEqual([p["callee"] for p in patterns], ["AcquireMemory"])

    def test_zero_check_is_a_value_rule(self):
        # CVE-2016-4302 (libarchive): a zero dictionary size must not reach Ppmd7_Alloc
        [p] = fix("Ppmd7_Alloc(&rar->ctx, rar->dict_size);",
                  "if (rar->dict_size == 0) return (ARCHIVE_FATAL);\nPpmd7_Alloc(&rar->ctx, rar->dict_size);"
                  ).type_two()
        self.assertEqual((p["callee"], p["critical_args"][0]["checked"]), ("Ppmd7_Alloc", ["rar->dict_size"]))

    def test_guard_on_unrelated_values(self):
        self.assertEqual(fix("copy(dst, n);", "if (flag) return -1;\ncopy(dst, n);").type_two(), [])


class ProjectExitTest(unittest.TestCase):
    def tearDown(self):
        csyntax.set_exits(())

    def test_error_macro_is_a_guard(self):
        # CVE-2018-1152 (libjpeg-turbo): the check fails through ERREXIT, which never returns
        before = "buf = (*mem->alloc_sarray)(cinfo, POOL, (JDIMENSION)(width * comps), (JDIMENSION)1);"
        after = ("if ((unsigned long long)width * (unsigned long long)comps > 0xFFFFFFFFULL)\n"
                 " ERREXIT(cinfo, JERR_WIDTH_OVERFLOW);\n" + before)
        self.assertEqual(fix(before, after).type_two(), [])
        csyntax.set_exits(["ERREXIT"])
        [p] = fix(before, after).type_two()
        self.assertEqual(p["callee"], "alloc_sarray")  # a call through a pointer: the member
        self.assertEqual(p["critical_args"][0]["index"], 2)
        self.assertEqual(p["critical_args"][0]["checked"], ["comps", "width"])

    def test_callee_names(self):
        def name(code):
            return csyntax.callee_name(csyntax.calls(csyntax.parse(code))[0])

        self.assertEqual(name("f(x);"), "f")
        self.assertEqual(name("(*c->mem->alloc)(x);"), "alloc")
        self.assertEqual(name("c->io.read(x);"), "read")

    def test_a_cast_to_a_typedef_is_not_a_call(self):
        calls = csyntax.calls(csyntax.parse("x = f((SIZE)(a * b));"))
        self.assertEqual([csyntax.callee(c) for c in calls], ["f"])

    def test_macros_that_always_leave(self):
        leaves = csyntax.always_leaves
        self.assertTrue(leaves("((c)->err->code = (x), (*(c)->err->error_exit)((void *)(c)))"))
        self.assertTrue(leaves("{ log_it(e); if (im) free_it(im); return NULL; }"))
        self.assertFalse(leaves("do { if (r == EOF) return 0; } while (0)"))
        self.assertFalse(leaves("x ? abort() : 0"))
        self.assertFalse(leaves("cleanup(x)"))

    def test_exit_names_of_a_project(self):
        src = Path(tempfile.mkdtemp())
        (src / "err.h").write_text(
            "#define FAIL(c) \\\n  do { report(c); return -1; } while (0)\n"
            "#define CHECK(r) if ((r) < 0) return 0\n"
            "void die(const char *m) __attribute__((noreturn));\n"
            "_Noreturn void bail(int code);\n")
        self.assertEqual(csyntax.exit_names(src), ["FAIL", "bail", "die"])


if __name__ == "__main__":
    unittest.main()
