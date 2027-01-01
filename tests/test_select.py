import tempfile
import unittest
from pathlib import Path

from callsite_hunter import align, csyntax
from callsite_hunter.select import FunctionFix, _group, _whole_function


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


class FailureTest(unittest.TestCase):
    """A rule describes the failure, whichever way the fix wrote its check."""

    def check(self, pre, post):
        [p] = fix(pre, post).type_one()
        c = p["check"]
        return c["operator"], (c["compared_to"] or {}).get("text"), c["polarity"]

    def test_value_on_the_right(self):
        self.assertEqual(self.check("r = read_it(s, n);\nuse(s);",
                                    "r = read_it(s, n);\nif (0 > r) return -1;\nuse(s);"),
                         ("<", "0", "failure"))
        self.assertEqual(self.check("read_it(s, n);\nuse(s);", "if (n != read_it(s, n)) return -1;\nuse(s);"),
                         ("!=", "n", "failure"))

    def test_use_wrapped_in_the_success_case(self):
        # CVE-2026-109272 (ImageMagick)
        self.assertEqual(self.check("p = make(n);\ncopy_to(p, q);",
                                    "p = make(n);\nif (p != NULL) {\n copy_to(p, q);\n}"),
                         ("==", "NULL", "success"))
        # CVE-2015-8900 (ImageMagick)
        self.assertEqual(self.check('sscanf(s, "%d", &w);\nimage->w = w;',
                                    'if (sscanf(s, "%d", &w) == 1)\n image->w = w;'),
                         ("!=", "1", "success"))

    def test_success_with_an_else_that_leaves(self):
        self.assertEqual(self.check("p = make(n);\nuse(p);",
                                    "p = make(n);\nif (p != NULL) { use(p); } else { return -1; }"),
                         ("==", "NULL", "success"))

    def test_writing_through_a_pointer_uses_it(self):
        # CVE-2025-54874 (openjpeg): the body works with *out, so r is nonzero on success
        self.assertEqual(self.check("r = header(in, out);\nif (out && *out) { (*out)->space = 1; }",
                                    "r = header(in, out);\nif (r && out && *out) { (*out)->space = 1; }"),
                         ("!", None, "success"))

    def test_loop_condition(self):
        # CVE-2015-8900 (ImageMagick): the loop goes on while all is well
        pre = "c = next_byte(in);\nwhile (c != 10) c = skip(c);"
        self.assertEqual(self.check(pre, pre.replace("c != 10", "c != 10 && c != EOF")),
                         ("==", "EOF", "success"))

    def test_error_flag_in_the_body(self):
        # CVE-2016-10061 (ImageMagick): the function goes on, but the status says it failed
        self.assertEqual(self.check("fputc(c, file);", "if (fputc(c, file) != c)\n status = False;"),
                         ("!=", "c", "failure"))

    def test_atoms(self):
        def atoms(code):
            [(condition, _)] = csyntax.conditions(csyntax.parse(f"if ({code}) return;"))
            return [(csyntax.bare(a.left), a.operator, a.right and csyntax.bare(a.right))
                    for a in csyntax.atoms(condition)]

        self.assertEqual(atoms("!(a < 0 || !b) && NULL == (char *) c"),
                         [("a", ">=", "0"), ("b", "truth", None), ("c", "==", "NULL")])


class CheckedBeforeTest(unittest.TestCase):
    def test_the_same_text_at_another_call(self):
        # CVE-2016-10069 (ImageMagick): reading the height was checked, reading the frames was not
        pre = "h = ReadLong(in);\nif (h == 0) return 0;\nn = ReadLong(in);\nuse(n);"
        post = pre.replace("use(n);", "if (n == 0) return 0;\nuse(n);")
        [p] = fix(pre, post).type_one()
        self.assertEqual((p["callee"], p["check"]["variable"]), ("ReadLong", "n"))

    def test_output_of_a_call_whose_result_was_checked(self):
        # CVE-2020-9308 (libarchive)
        pre = "if (!read_number(a, &n)) return 0;\nuse(n);"
        [p] = fix(pre, pre.replace("use(n)", "if (n == 0) return 0;\nuse(n)")).type_one()
        self.assertEqual(p["check"]["value"], {"kind": "output", "index": 1})

    def test_rewritten_check(self):
        pre = "p = make(n);\nif (!p) return 0;\nuse(p);"
        self.assertEqual(fix(pre, pre.replace("!p", "p == NULL")).patterns(), [])

    def test_freeing_a_result_is_not_a_check_of_the_call(self):
        # CVE-2016-10058 (ImageMagick): the fix plugs a leak
        self.assertEqual(fix("p = make(n);\nuse(p);\nreturn 0;",
                             "p = make(n);\nuse(p);\nif (p != NULL) p = DestroyIt(p);\nreturn 0;").patterns(),
                         [])

    def test_string_comparison_is_not_a_failure(self):
        self.assertEqual(fix("strncmp(p, q, 4);\nuse(p);",
                             "if (strncmp(p, q, 4) != 0) return 0;\nuse(p);").type_one(), [])


class OneConditionTest(unittest.TestCase):
    """A new condition protects the call that a bad value harms, not every call that gets it."""

    def callees(self, pre, post):
        return [p["callee"] for p in fix(pre, post).type_two()]

    def test_arithmetic_on_the_checked_value(self):
        # CVE-2012-2841 (libexif): maxlen - 1 wraps around for maxlen == 0
        body = "describe(val, maxlen);\nstrncpy(val, data, maxlen - 1);\nformat_it(e, val, maxlen);"
        self.assertEqual(self.callees(body, "if (!maxlen) return val;\n" + body), ["strncpy"])

    def test_through_a_variable(self):
        # CVE-2016-10507 (openjpeg)
        body = "stride = width * 4;\nbuf = calloc(1, stride * height);\nshow(width, height);"
        post = "if (width == 0 || height == 0) return;\n" + body
        self.assertEqual(self.callees(body, post), ["calloc"])
        [p] = fix(body, post).type_two()
        self.assertEqual(p["critical_args"][0]["checked"], ["height", "width"])

    def test_another_branch_is_not_protected(self):
        pre = "if (a) { copy(d, n); } else { move(d, n); }"
        post = "if (a) { if (n > MAX) return; copy(d, n); } else { move(d, n); }"
        self.assertEqual(self.callees(pre, post), ["copy"])

    def test_null_pointer_passed_on(self):
        # CVE-2017-13658 (ImageMagick): Destroy must not get NULL
        [p] = fix("q = DestroyIt(q);", "if (q != NULL) q = DestroyIt(q);").type_two()
        self.assertEqual((p["callee"], p["guard"]["requires"][0]["operator"]), ("DestroyIt", "=="))


class RequirementTest(unittest.TestCase):
    """guard.requires: the failure as a comparison of one argument."""

    def requires(self, condition, call="copy(dst, n, m)"):
        [p] = fix(f"{call};", f"if ({condition}) return -1;\n{call};").type_two()
        return [(r["index"], r["operator"], r["bound"]["kind"], r["bound"]["text"], r["bound"]["index"])
                for r in p["guard"].get("requires", [])]

    def test_kinds_of_bound(self):
        self.assertEqual(self.requires("n < 0"), [(1, "<", "constant", "0", None)])
        self.assertEqual(self.requires("n > m"), [(1, ">", "argument", "m", 2)])
        self.assertEqual(self.requires("n > size_of(src)"), [(1, ">", "expression", "size_of(src)", None)])

    def test_bound_on_the_left(self):
        self.assertEqual(self.requires("MAX_LEN < n"), [(1, ">", "constant", "MAX_LEN", None)])

    def test_two_tests_of_one_argument(self):
        self.assertEqual([r[1:4:2] for r in self.requires("n < 0 || n > 9", "copy(dst, n)")],
                         [("<", "0"), (">", "9")])

    def test_wrapped_call_gives_the_failure(self):
        [p] = fix("copy(dst, n);", "if (n <= 16) { copy(dst, n); }").type_two()
        self.assertEqual(p["guard"]["requires"], [
            {"index": 1, "operator": ">", "bound": {"kind": "constant", "text": "16", "index": None}}])

    def test_left_out_if_the_condition_needs_more(self):
        self.assertEqual(self.requires("n > 9 && strict", "copy(dst, n)"), [])
        self.assertEqual(self.requires("n != (int) n", "copy(dst, n)"), [])


class ClampTest(unittest.TestCase):
    def test_clamp(self):
        # CVE-2013-0211 (libarchive)
        [p] = fix("write_it(a, s);", "if (s > max)\n s = max;\nwrite_it(a, s);").patterns()
        self.assertEqual((p["callee"], p["guard"]["kind"]), ("write_it", "clamp"))
        self.assertEqual(p["guard"]["requires"][0]["operator"], ">")

    def test_clamped_copy(self):
        # CVE-2020-0093 (libexif)
        [p] = fix("memcpy(d, e, s);",
                  "int len = s;\nif (size < s) len = size;\nmemcpy(d, e, len);").patterns()
        self.assertEqual((p["guard"]["kind"], p["critical_args"][0]["index"]), ("clamp", 2))

    def test_flushed_buffer(self):
        # CVE-2019-13305 (ImageMagick)
        pre = "strncpy(q, src, n);\nq += n;"
        post = "if (q - buf + n >= sizeof(buf)) { flush(buf); q = buf; }\n" + pre
        [p] = fix(pre, post).patterns()
        self.assertEqual((p["callee"], p["guard"]["kind"]), ("strncpy", "clamp"))

    def test_checked_arithmetic_is_not_a_clamp(self):
        pre = "n = (n + 7) & ~7;\nbuf = resize(buf, n);"
        post = "if (n <= LIMIT) n = (n + 7) & ~7;\nbuf = resize(buf, n);"
        self.assertEqual(fix(pre, post).type_two(), [])


class SizeTest(unittest.TestCase):
    """The fix computes the size a call gets differently."""

    def rule(self, pre, post):
        [p] = fix(pre, post).patterns()
        requires = p["guard"].get("requires")
        return p["callee"], p["guard"]["kind"], requires and requires[0]["operator"]

    def test_larger_argument(self):
        # CVE-2019-10131 and CVE-2016-7528 (ImageMagick)
        self.assertEqual(self.rule("p = alloc(n, 4);", "p = alloc(n + 1, 4);"), ("alloc", "size", "<"))
        self.assertEqual(self.rule("p = alloc(n, 4);", "p = alloc(MAX(n, m), 4);"), ("alloc", "size", "<"))

    def test_changed_variable(self):
        # CVE-2021-3610 (ImageMagick)
        self.assertEqual(self.rule("n = 2 * strip;\np = alloc(n);", "n = 4 * strip;\np = alloc(n);"),
                         ("alloc", "size", "<"))

    def test_new_variable(self):
        # CVE-2019-13307 (ImageMagick)
        self.assertEqual(self.rule("int n = f();\np = alloc(n);",
                                   "int rows = MAX(f(), g());\np = alloc(rows);"),
                         ("alloc", "size", "<"))

    def test_added_to_a_size(self):
        # CVE-2023-3195 (ImageMagick)
        self.assertEqual(self.rule("n = a * b;\np = alloc(n);", "n = a * b;\nn += c;\np = alloc(n);"),
                         ("alloc", "size", "<"))

    def test_smaller_length(self):
        # CVE-2026-109273 (ImageMagick)
        self.assertEqual(self.rule("set_length(s, i + 1);", "set_length(s, i);"), ("set_length", "size", ">"))

    def test_wide_multiplication(self):
        # CVE-2016-5844 (libarchive)
        self.assertEqual(self.rule("n = 2048 * v->at;\nconsume(a, n);",
                                   "n = 2048 * (int64_t) v->at;\nconsume(a, n);"),
                         ("consume", "widened", None))

    def test_nothing_claimed(self):
        for pre, post in (("p = alloc(n);", "p = alloc(m);"),               # other names
                          ("p = alloc(n);", "p = alloc((size_t) n);"),      # style
                          ("p = alloc(n, 4 * m);", "p = alloc(n * m, 4);"),  # the same product
                          ("char *p;\nread_it(p, 4);", "char *p;\nread_it(p + 1, 4);"),  # a pointer
                          ("n = 255;\np = alloc(n);", "n = 256;\np = alloc(n);"),
                          # a new name for the same value
                          ("write_it(p, 9 - left);", "int n = 0;\nn = 9 - left;\nwrite_it(p, n);"),
                          ("n += 2 * a;\np = alloc(n);", "q = 2 * a;\nn += q;\np = alloc(n);"),
                          ("show(n);", "show(n + 1);")):                     # takes no size
            self.assertEqual([p["guard"]["condition"] for p in fix(pre, post).patterns()], [], post)


class AlignTest(unittest.TestCase):
    def test_moved_and_changed_items(self):
        pairs = align.pair(["a1", "b1", "c1"], ["b1", "x1", "c2", "a1"], lambda t: t, lambda t: t[0])
        self.assertEqual(pairs, {0: 1, 2: 2, 3: 0})

    def test_ambiguous_leftovers_are_not_paired(self):
        pairs = align.pair(["a1", "m", "b"], ["m", "a2", "a3", "b"], lambda t: t, lambda t: t[0])
        self.assertEqual(pairs, {0: 1, 3: 2})


class GroupTest(unittest.TestCase):
    def test_different_kinds_of_guard_stay_apart(self):
        pre = "copy(d, n);\ncopy(e, m);"
        found = fix(pre, "if (n < 0) return;\ncopy(d, n);\nif (m > max) m = max;\ncopy(e, m);").patterns()
        groups = _group([{"cve": "CVE-0000-0001", **p} for p in found])
        self.assertEqual([g["guard"]["kind"] for g in groups], ["early-exit", "clamp"])


class WholeFunctionTest(unittest.TestCase):
    def test_function_cut_at_form_feeds(self):
        # Stage 1 counts a form feed as a line end when it cuts, but not when it finds the function
        path = Path(tempfile.mkdtemp()) / "post.c"
        path.write_text("int a;\n\f\nint b;\nint f(int n)\n{\n  use(n);\n  return n;\n}\n")
        cut = "int b;\nint f(int n)\n{\n  use(n);\n  return n;"
        self.assertEqual(_whole_function(cut, path, "f"), "int f(int n)\n{\n  use(n);\n  return n;\n}")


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
