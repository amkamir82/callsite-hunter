"""End-to-end checks of the matcher on a real Joern graph of tests/fixtures/scan/sample.c.

Skipped when Joern is not installed. Building the graph takes about half a minute.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from callsite_hunter import csyntax, graph, match, rules, scan, values
from callsite_hunter.backends import joern

FIXTURE = Path(__file__).parent / "fixtures" / "scan"

RET = {"type": "I", "callee": "gdGetBuf",
       "check": {"value": {"kind": "return"}, "operator": "!=",
                 "compared_to": {"kind": "argument", "index": 1, "text": "size"}}}
SCANF = {"type": "I", "callee": "sscanf",
         "check": {"value": {"kind": "return"}, "operator": "!=",
                   "compared_to": {"kind": "constant", "text": "1"}}}
OUT = {"type": "I", "callee": "gdGetWord",
       "check": {"value": {"kind": "output", "index": 0}, "polarity": "failure", "operator": ">",
                 "compared_to": {"kind": "constant", "text": "gdMaxColors"}}}
ALLOC = {"type": "II", "callee": "gdMalloc",
         "guard": {"kind": "early-exit", "requires": [
             {"index": 0, "operator": ">", "bound": {"kind": "constant", "text": "100000000"}}]},
         "critical_args": [{"index": 0, "checked": ["gdImageSX(im)"], "shape": ["*"], "factors": 2}]}




def fill_rule(condition, callee="fill", index=1, **guard):
    return {"type": "II", "callee": callee,
            "guard": {"kind": "early-exit", "condition": condition, **guard},
            "critical_args": [{"index": index, "checked": ["len"], "shape": []}]}


TOO_LARGE = fill_rule("(len > 1000)")
GET = {"type": "I", "callee": "get",
       "check": {"value": {"kind": "output", "index": 0}, "operator": ">", "polarity": "failure",
                 "compared_to": {"kind": "constant", "text": "1000"}, "result_test_helps": True}}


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
        joern.export(cls.tmp / "cpg.bin", ["gdGetBuf", "gdGetWord", "gdMalloc", "sscanf", "create",
                                            "fill", "get", "store_limit", "store_same", "store_null",
                                            "store_by_pointer", "grid", "roomy", "too_large",
                                            "too_large_loose", "reserve", "memcpy", "read_count", "read_char",
                                            "make_box", "small_only", "one_unknown", "in_table",
                                            "shared_function"],
                     cls.tmp / "graph.jsonl", cls.tmp / "joern.log")
        cls.methods = {m.name: m for m in graph.load(cls.tmp / "graph.jsonl")}
        constants = joern.constant_macros(src)
        exits = set(csyntax.exit_names(src)) | csyntax.DEFAULT_EXITS
        types = values.read_types(src)
        for m in cls.methods.values():
            m.constants = constants
            m.exits = exits
            m.types = types
        cls.definitions = scan.Definitions(scan.pointer_targets(src, types.returns))
        for m in cls.methods.values():
            cls.definitions.add(m)
        callers = values.CallerRanges(types.private)
        for m in cls.methods.values():
            callers.add(m)
        for m in cls.methods.values():
            m.entry_ranges = callers.of(m)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def verdict(self, function, pattern):
        m = self.methods[function]
        [call] = m.calls(pattern["callee"])
        callee = self.methods.get(pattern["callee"])
        return match.check(m, call, pattern, callee, self.definitions)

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
        # size = w * h, both checked from above only: two negative factors still give a large size
        self.assertVerdict("alloc_derived", ALLOC, "weak", "guard-unproven")
        # BAIL() never returns, so there is a guard (from above only, like alloc_derived)
        self.assertVerdict("alloc_bail", ALLOC, "weak", "guard-unproven")
        # An `if` before the call that doesn't stop it is not a guard.
        self.assertVerdict("alloc_if_before", ALLOC, "finding", "missing-guard")

    def test_parameters_are_reported(self):
        v = self.verdict("alloc_unguarded", ALLOC)
        self.assertEqual(v["arguments"][0]["from_parameter"], ["h", "w"])

    def assertGuard(self, function, pattern, verdict, guard, handled=None):
        v = self.verdict(function, pattern)
        self.assertEqual((v["verdict"], v["guard_status"]), (verdict, guard), f"{function}: {v}")
        self.assertRegex(v.get("handled_by", ""), handled or "^$", function)
        return v

    def test_a_guard_must_be_enough(self):
        for function in ("guard_same", "guard_stricter", "guard_const"):
            self.assertGuard(function, TOO_LARGE, "ok", "sufficient")
        v = self.assertGuard("guard_looser", TOO_LARGE, "weak", "unknown")
        self.assertEqual(v["arguments"][0]["possible"], [0, 5000])
        self.assertGuard("guard_wrong_way", TOO_LARGE, "weak", "unknown")
        self.assertGuard("guard_clamp", TOO_LARGE, "ok", "none", "0 to 1000")
        self.assertEqual(self.verdict("guard_clamp_half", TOO_LARGE)["verdict"], "finding")
        # what malloc(n) or read(p + n) returned says nothing about n
        self.assertGuard("guard_other_call", TOO_LARGE, "finding", "none")

    def test_a_guard_ends_when_the_value_changes(self):
        zero = fill_rule("(!len)")
        self.assertGuard("guard_then_changed", zero, "weak", "unknown")
        # MIN(n - 1, 9000) with n possibly 0 wraps around, whatever was checked before
        under = {**zero, "critical_args": [{"index": 1, "checked": ["len"], "shape": ["-"]}]}
        self.assertNotEqual(self.verdict("min_underflow", under)["verdict"], "ok")

    def test_agreed_fields_win_over_the_condition_text(self):
        rule = fill_rule("(strange(len) ? 1 : 0)", requires=[
            {"index": 1, "operator": ">", "bound": {"kind": "constant", "text": "1000"}}])
        self.assertGuard("guard_same", rule, "ok", "sufficient")
        self.assertGuard("guard_looser", rule, "weak", "unknown")
        # nothing known about what the fix needs: no guard can be shown to be enough
        self.assertGuard("guard_same", fill_rule("(strange(len) ? 1 : 0)"), "weak", "unknown")

    def test_values_that_cannot_fail(self):
        self.assertGuard("min_macro", TOO_LARGE, "ok", "none", "0 to 500")
        self.assertGuard("type_limit", TOO_LARGE, "ok", "none", "3 to 258")
        self.assertGuard("guard_copy", TOO_LARGE, "ok", "none", "equal value")
        self.assertGuard("type_too_wide", TOO_LARGE, "finding", "none")
        # a product that wrapped is small; that doesn't show the real one is
        self.assertGuard("wraps", fill_rule("(len > 0xFFFFFFFF)"), "finding", "none")

    def test_macro_arguments_are_counted_as_written(self):
        rule = fill_rule("(len > 1000)", callee="FILL_FROM", index=2)
        self.assertGuard("macro_call", rule, "ok", "sufficient")
        m = self.methods["macro_call"]
        [call] = m.calls("FILL_FROM")
        self.assertEqual([graph.bare(m.code(a)) for a in m.arguments(call)], ["0", "b", "n"])

    def test_out_of_work_means_unknown_not_safe(self):
        for m in self.methods.values():
            m.values = None
        with mock.patch.object(values, "MAX_STEPS", -1):
            safe = [name for name, m in self.methods.items() for call in m.calls("fill")
                    if match.check(m, call, TOO_LARGE, None, self.definitions).get("handled_by")]
            zero = values.Values(next(iter(self.methods.values()))).range(0, 1)
        for m in self.methods.values():
            m.values = None
        self.assertEqual((safe, zero), ([], (0, 0)))

    def test_helpers(self):
        self.assertGuard("helper_enough", TOO_LARGE, "ok", "sufficient")
        self.assertGuard("helper_not_enough", TOO_LARGE, "weak", "unknown")

    def test_callee_must_reject_the_same_thing(self):
        def rule(callee, index=1):
            return fill_rule("(len > 1000)", callee=callee, index=index)
        self.assertGuard("call_same", rule("store_same"), "skip", "sufficient", "store_same checks it")
        self.assertGuard("call_limit_tested", rule("store_limit"), "skip", "sufficient", "caller tests")
        self.assertGuard("call_limit_untested", rule("store_limit"), "finding", "none")
        self.assertGuard("call_null", rule("store_null"), "finding", "none")  # an unrelated check
        # a limit as wide as the type, and a limit on a factor of the product the fix limits
        self.assertGuard("call_roomy", rule("roomy"), "finding", "none")
        product = {**fill_rule("(x->w * x->h > size_of(f))", callee="grid"), "critical_args": [
            {"index": 1, "checked": ["x->w"], "shape": []}, {"index": 2, "checked": ["x->h"], "shape": []}]}
        self.assertGuard("call_grid", product, "finding", "none")
        self.assertGuard("call_pointer", rule("store_by_pointer", 2), "skip", "sufficient", "store_limit")

    def test_result_protects_outputs(self):
        self.assertGuard("out_result", GET, "ok", "sufficient", "own return value")
        self.assertGuard("out_result_ignored", GET, "finding", "none")
        self.assertGuard("out_guard", GET, "ok", "sufficient")
        self.assertGuard("out_guard_loose", GET, "weak", "unknown")
        # the fixed function tested the result all along, so that is not what was missing
        check = {**GET["check"], "result_test_helps": False}
        self.assertGuard("out_result", {**GET, "check": check}, "finding", "none")
        # ... which lowers a rule about a missing value, but not one about a limit
        check = {**check, "operator": "==", "compared_to": {"kind": "constant", "text": "0"}}
        self.assertGuard("out_result", {**GET, "check": check}, "weak", "none", "own return value")
        self.assertGuard("out_result_ignored", {**GET, "check": check}, "finding", "none")

    def test_a_size_rule_needs_the_same_mistake(self):
        rule = fill_rule("4 * n", callee="reserve", index=0, kind="size", replaces="3 * n")
        self.assertVerdict("size_old", rule, "finding", "missing-guard")
        self.assertVerdict("size_through_variable", rule, "finding", "missing-guard")
        self.assertVerdict("size_new", rule, "ok", "guarded")
        self.assertVerdict("size_unrelated", rule, "skip", "other-shape")
        # `n` alone looks like any size: the function must also know what the fix adds
        rule = fill_rule("rows + extra", callee="reserve", index=0, kind="size", replaces="rows")
        self.assertVerdict("size_plain", rule, "skip", "other-shape")
        self.assertVerdict("size_plain_extra", rule, "finding", "missing-guard")

    def test_a_widened_product_must_be_able_to_wrap(self):
        rule = fill_rule("a * (size_t) b", kind="widened", replaces="a * b")
        rule["critical_args"][0]["shape"] = ["*"]
        self.assertVerdict("widen_wraps", rule, "finding", "missing-guard")
        self.assertVerdict("widen_small", rule, "ok", "safe-value")
        self.assertVerdict("guard_same", rule, "skip", "other-shape")

    def test_a_clamp_at_a_local_limit(self):
        rule = fill_rule("(len > avail)", callee="memcpy", index=2, kind="clamp")
        self.assertVerdict("room_any_limit", rule, "weak", "limited")
        self.assertVerdict("room_no_limit", rule, "finding", "missing-guard")
        self.assertVerdict("room_made_for_it", rule, "ok", "safe-value")
        self.assertVerdict("room_after_start", rule, "ok", "safe-value")
        self.assertVerdict("room_start_forgotten", rule, "finding", "missing-guard")

    def test_a_limit_of_one_value_is_not_a_rule_for_all(self):
        rule = {"type": "I", "callee": "read_count", "check": {
            "value": {"kind": "return"}, "polarity": "failure", "operator": ">",
            "compared_to": {"kind": "expression", "text": "size_of(file)"}}}
        self.assertVerdict("count_as_size", rule, "finding", "stored-unchecked")
        self.assertVerdict("count_as_data", rule, "skip", "no-risky-use")
        self.assertVerdict("count_limited", rule, "weak", "limited")
        self.assertVerdict("count_in_table", rule, "finding", "stored-unchecked")

    def test_a_check_after_the_use_is_too_late(self):
        rule = {"type": "I", "callee": "make_box", "check": {
            "value": {"kind": "return"}, "polarity": "failure", "operator": "==",
            "compared_to": {"kind": "expression", "text": "(struct box *) NULL"}}}
        self.assertVerdict("box_checked", rule, "ok", "checked")
        self.assertVerdict("box_checked_late", rule, "finding", "stored-unchecked")
        self.assertVerdict("box_next_round", rule, "finding", "stored-unchecked")

    def test_a_test_of_something_computed_is_no_test(self):
        rule = {"type": "I", "callee": "read_char", "check": {
            "value": {"kind": "return"}, "polarity": "failure", "operator": "==",
            "compared_to": {"kind": "constant", "text": "-1"}}}
        self.assertVerdict("char_end_tested", rule, "ok", "checked")
        for function in ("char_other_tested", "char_class_tested", "char_bit_tested"):
            self.assertVerdict(function, rule, "weak", "checked-differently")

    def test_all_callers_of_a_static_function(self):
        self.assertVerdict("small_only", TOO_LARGE, "ok", "safe-value")
        for function in ("one_unknown", "in_table", "shared_function"):
            self.assertVerdict(function, TOO_LARGE, "finding", "missing-guard")


class GraphTest(unittest.TestCase):
    def test_a_macro_joern_does_not_know_is_still_that_macro(self):
        m = graph.Method({"name": "f", "entry": 1, "exit": 2, "nodes": [
            {"id": 3, "label": "IDENTIFIER", "name": "NULL", "code": "<unknown> NULL"}]})
        self.assertEqual(m.code(3), "NULL")

    def test_an_assignment_with_one_side_is_an_unknown_write(self):
        m = graph.Method({
            "name": "f", "entry": 1, "exit": 2, "ast": [[3, 4], [5, 6], [5, 7]], "nodes": [
                {"id": 3, "label": "CALL", "name": graph.ASSIGNMENT, "code": "n = ()"},
                {"id": 4, "label": "IDENTIFIER", "name": "n", "code": "n", "arg_index": 1},
                {"id": 5, "label": "CALL", "name": graph.ASSIGNMENT, "code": "k = n"},
                {"id": 6, "label": "IDENTIFIER", "name": "k", "code": "k", "arg_index": 1},
                {"id": 7, "label": "IDENTIFIER", "name": "n", "code": "n", "arg_index": 2}]})
        self.assertEqual(m.calls(graph.ASSIGNMENT), [5])
        v = values.Values(m, None)
        self.assertEqual(v._writes, {"n": [3], "k": [5]})


class RulesTest(unittest.TestCase):
    def requirement(self, condition, kind="early-exit"):
        rule = fill_rule(condition, kind=kind) if kind == "early-exit" else \
            {**fill_rule(condition), "guard": {"kind": kind, "condition": condition}}
        return [(r.kind, r.operator, r.number)
                for r in rules.argument_requirements(rule, rule["critical_args"][0])]

    def test_requirements_from_the_condition(self):
        self.assertEqual(self.requirement("(!p || !len)"), [("value", "==", 0)])
        self.assertEqual(self.requirement("(LIMIT < len)"), [("value", ">", None)])
        self.assertEqual(self.requirement("(len > 0 && p)", "enclosing"), [("value", "<=", 0)])
        self.assertEqual(self.requirement("(len != (BIG) ((size_t) len))"), [("fits", None, None)])
        self.assertEqual(self.requirement("(len - 4 < q)"), [])

    def test_result_requirement(self):
        def result(op, kind, text, condition, **more):
            check = {"value": {"kind": "return"}, "operator": op, "condition": condition,
                     "compared_to": {"kind": kind, "text": text}, **more}
            r = rules.result_requirement({"check": check})
            return r.operator, r.number
        # older patterns: the value on the right, and a test for success
        self.assertEqual(result(">", "expression", "n", "(n > f(x))"), ("<", None))
        self.assertEqual(result("!=", "expression", "(T *) NULL", "(p != (T *) NULL)"), ("==", 0))
        self.assertEqual(result("<", "expression", "n", "(n > f(x))", polarity="failure"), ("<", None))

    def test_separates(self):
        self.assertTrue(match.separates("<=", 0, "<", 0))     # `n <= 0` also catches `n < 0`
        self.assertFalse(match.separates("==", 0, "<", 0))    # `n == 0` doesn't
        self.assertTrue(match.separates("==", 2, "!=", 2))
        self.assertFalse(match.separates("<=", 0, "!=", 2))   # one value read instead of two


if __name__ == "__main__":
    unittest.main()
