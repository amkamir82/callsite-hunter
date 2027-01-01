"""The benchmark on small invented code: no network and no Joern."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from callsite_hunter import bench, csyntax, graph, values
from callsite_hunter.backends import joern
from callsite_hunter.workspace import Project, Workspace

COMPARISON = {"!=": "<operator>.notEquals", "==": "<operator>.equals", "<": "<operator>.lessThan"}


def tiny_graph(file, code):
    """A graph with only what a return-value check needs: calls, comparisons and conditions."""
    lines = []
    for function in csyntax.parse(code).named_children:
        if function.type != "function_definition":
            continue
        nodes, ast, conditions = [], [], []

        def visit(node, parent, parent_label, index, nodes=nodes, ast=ast, conditions=conditions):
            label, name = None, None
            if node.type == "call_expression":
                label, name = "CALL", csyntax.callee_name(node)
            elif node.type == "binary_expression":
                label, name = "CALL", COMPARISON[csyntax.text(node.child_by_field_name("operator"))]
            elif node.type == "identifier":
                label, name = "IDENTIFIER", csyntax.text(node)
            elif node.type == "number_literal":
                label = "LITERAL"
            elif node.type == "if_statement":
                label = "CONTROL_STRUCTURE"
            elif node.type == "compound_statement":
                label = "BLOCK"
            if label:
                nid = len(nodes) + 10
                nodes.append({"id": nid, "label": label, "code": csyntax.text(node), "name": name or "",
                              "line": csyntax.line(node), "order": nid,
                              "arg_index": index if parent_label == "CALL" else -1})
                if parent is not None:
                    ast.append([parent, nid])
                parent, parent_label = nid, label
            children = csyntax.argument_nodes(node) if node.type == "call_expression" else node.named_children
            for i, child in enumerate(children, 1):
                before = len(nodes)
                visit(child, parent, parent_label, i)
                if node.type == "if_statement" and i == 1 and len(nodes) > before:
                    conditions.append([parent, before + 10])

        visit(function.child_by_field_name("body"), None, None, 0)
        declarator = function.child_by_field_name("declarator").child_by_field_name("declarator")
        lines.append({"name": csyntax.text(declarator), "file": file, "line": csyntax.line(function),
                      "entry": 1, "exit": 2, "nodes": nodes, "ast": ast, "conditions": conditions})
    return lines


def fake_parse(src, cpg, log_path, defines=()):
    cpg.write_text(str(src))


def fake_export(cpg, names, out, log_path, mode="callers"):
    src = Path(cpg.read_text())
    rows = [m for p in sorted(src.rglob("*.c")) for m in tiny_graph(str(p.relative_to(src)), p.read_text())]
    out.write_text("".join(json.dumps(m) + "\n" for m in rows if m["name"] in names))


RULE = {"id": "CVE-1#1", "cve": "CVE-1", "commit": "c1", "file": "a.c", "function": "load", "type": "I",
        "callee": "read_it", "call": {"line": 3, "text": "read_it(b, n)"},
        "check": {"value": {"kind": "return"}, "operator": "!=",
                  "compared_to": {"kind": "argument", "index": 1, "text": "n"}}}
CALLED = "int load(char *b, int n)\n{\n%s\n}\n"
CHECKED = "if (read_it(b, n) != n) return 1;"


def places(pre, post, rule=RULE):
    return bench.repaired_calls(rule, [("load", CALLED % pre, CALLED % post, 0, 0)])


def version(body, name="load"):
    methods = [graph.Method(m) for m in tiny_graph("a.c", (CALLED % body).replace("load", name))]
    return bench.Version(methods, set())


def gate(pre, post, rule=RULE):
    versions = {"before": version(pre), "after": version(post)}
    return bench.gate_rule(rule, places(pre, post, rule), versions, "a.c")


class PlaceTest(unittest.TestCase):
    def test_line_and_text_on_both_sides(self):
        [(function, before, after)] = places("read_it(b, n);", "\n" + CHECKED,
                                             {**RULE, "call": {"line": 4, "text": "read_it(b, n)"}})
        self.assertEqual((function, before.line, after.line), ("load", 3, 4))

    def test_equal_calls_are_told_apart_by_order(self):
        rule = {**RULE, "call": {"line": 4, "text": "read_it(b, n)"}}
        [(_, before, after)] = places("read_it(b, n);\nread_it(b, n);", "read_it(b, n);\n" + CHECKED, rule)
        self.assertEqual((before.line, after.line), (4, 4))

    def test_equal_calls_when_the_fix_removes_one(self):
        rule = {**RULE, "call": {"line": 4, "text": "read_it(b, n)"}}
        [(_, before, _)] = places("read_it(b, n);\nopen_it(b);\nread_it(b, n);\nclose_it(b);",
                                  "open_it(b);\n" + CHECKED + "\nclose_it(b);", rule)
        self.assertEqual(before.line, 5)

    def test_edited_argument(self):
        [(_, before, _)] = places("read_it(b, 8);", CHECKED)
        self.assertEqual(before.text, "read_it(b, 8)")

    def test_two_calls_on_one_line(self):
        [(_, before, _)] = places("read_it(b, n); read_it(b, n);", "read_it(b, n); " + CHECKED)
        self.assertEqual(before.rank, 0)
        m = version("read_it(b, n); read_it(b, n);")
        first = bench.find_call(m, "a.c", bench.Place(3, "read_it(b, n)", "read_it", 0))
        second = bench.find_call(m, "a.c", bench.Place(3, "read_it(b, n)", "read_it", 1))
        self.assertNotEqual(first[1], second[1])

    def test_function_code_with_leading_empty_lines(self):
        self.assertEqual(bench._offset("int a;\nint b;\nint f(void);\n", "int f(void);\n"), 2)
        self.assertEqual(bench._offset("int a;\nint b;\nint f(void);\n", "\n\nint f(void);\n"), 0)

    def test_missing_call(self):
        self.assertEqual(places("other(b);", CHECKED), [("load", None, bench.Place(3, "read_it(b, n)",
                                                                                   "read_it"))])


class GateTest(unittest.TestCase):
    def test_pass(self):
        row = gate("read_it(b, n);", CHECKED)
        self.assertTrue(row["pass"])
        self.assertEqual((row["reason"], row["before"]["status"], row["after"]["status"]),
                         ("pass", "ignored", "checked"))

    def test_a_hit_elsewhere_does_not_count(self):
        # the first call is unchecked on both sides; the repaired call was already checked
        row = gate("read_it(b, 4);\n" + CHECKED, "read_it(b, 4);\n" + CHECKED,
                   {**RULE, "call": {"line": 4, "text": "read_it(b, n)"}})
        self.assertFalse(row["pass"])
        self.assertEqual(row["reason"], "ok before: checked")

    def test_still_flagged_after(self):
        row = gate("read_it(b, n);", "if (read_it(b, n) != 7) return 1;")
        self.assertEqual((row["pass"], row["reason"]),
                         (False, "still flagged after: weak/checked-differently"))

    def test_skipped_before(self):
        row = gate("use(read_it(b, n));", CHECKED)
        self.assertEqual((row["pass"], row["reason"]), (False, "skipped before: passed-on"))

    def test_site_not_found(self):
        row = gate("other(b);", CHECKED)
        self.assertEqual((row["outcome"], row["reason"]),
                         ("untested", "site not found before: not-in-source"))
        versions = {"before": version("read_it(b, n);", name="unrelated"), "after": version(CHECKED)}
        versions["before"].methods.clear()
        row = bench.gate_rule(RULE, places("read_it(b, n);", CHECKED), versions, "a.c")
        self.assertEqual((row["outcome"], row["reason"]), ("untested", "site not found before: not-in-graph"))
        found = gate("read_it(b, n);", CHECKED)
        self.assertEqual(bench.rule_key(row), bench.rule_key(found))  # compare() sees the same rule

    def test_a_missing_site_does_not_hide_a_judged_one(self):
        call = {"line": 3, "text": "read_it(b, n)"}
        rule = {**RULE, "examples": [{"function": "gone", "call": call}, {"function": "load", "call": call}]}
        self.assertEqual(gate("read_it(b, n);", CHECKED, rule)["outcome"], "pass")
        row = gate("use(read_it(b, n));", CHECKED, rule)
        self.assertEqual((row["outcome"], row["reason"]), ("fail", "skipped before: passed-on"))

    def test_one_site_still_flagged_fails_the_rule(self):
        call = {"text": "read_it(b, n)"}
        rule = {**RULE, "examples": [{"function": "load", "call": {**call, "line": 3}},
                                     {"function": "load", "call": {**call, "line": 4}}]}
        row = gate("read_it(b, n);\nread_it(b, n);", CHECKED + "\nread_it(b, n);", rule)
        self.assertEqual((row["pass"], row["sites_passed"], row["sites_total"]), (False, 1, 2))
        self.assertEqual(row["reason"], "still flagged after: finding/ignored")

    def test_rule_hash_ignores_the_number(self):
        self.assertEqual(bench.rule_hash(RULE), bench.rule_hash({**RULE, "id": "CVE-1#9"}))
        self.assertNotEqual(bench.rule_hash(RULE), bench.rule_hash({**RULE, "callee": "x"}))

    def test_compare_lists_only_changes(self):
        old = [gate("read_it(b, n);", CHECKED)]
        new = [gate("use(read_it(b, n));", CHECKED)]
        self.assertEqual(bench.compare(old, old), [])
        [(key, before, after)] = bench.compare(old, new)
        self.assertEqual((key[0], before, after), ("CVE-1", "pass", "skipped before: passed-on"))
        self.assertEqual(bench.compare(old, [])[0][2], "no rule")


class SameProblemTest(unittest.TestCase):
    def test_value_and_arguments(self):
        output = {**RULE, "check": {"value": {"kind": "output", "index": 0}}}
        two = {"type": "II", "critical_args": [{"index": 1}, {"index": 2}]}
        self.assertTrue(bench.same_problem(RULE, RULE))
        self.assertFalse(bench.same_problem(RULE, output))
        self.assertFalse(bench.same_problem(RULE, two))
        self.assertTrue(bench.same_problem(two, {"type": "II", "critical_args": [{"index": 2}]}))
        self.assertFalse(bench.same_problem(two, {"type": "II", "critical_args": [{"index": 0}]}))

    def test_earlier(self):
        self.assertTrue(bench.is_earlier((1, "p"), (2, "q")))
        self.assertFalse(bench.is_earlier((2, "p"), (2, "q")))   # same moment or same commit
        self.assertFalse(bench.is_earlier((1, "p"), (2, "p")))   # the same patch on another branch


class SourceTreeTest(unittest.TestCase):
    def test_needed_files(self):
        files = {
            "main.c": '#include "main.h"\nint load(int n)\n{\n  if (n) {}\n  return FIRST(n);\n}\n',
            "main.h": '#include <sub/deep.h>\n#define FIRST(n) (first(n) + 1)\n',
            "sub/deep.h": "int first(int n);\n",
            "first.c": "static int\nfirst (int n) /* why */\n{\n  int k = 3;\n  third(k);\n"
                       "  return second(n);\n}\n",
            "second.c": '#include "second.h"\nint second(int n)\n{\n  return n;\n}\n',
            "second.h": "\n", "third.c": "int third(int n)\n{\n  return n;\n}\n"}
        with tempfile.TemporaryDirectory() as tmp:
            for path, code in files.items():
                (Path(tmp) / path).parent.mkdir(exist_ok=True)
                (Path(tmp) / path).write_text(code)
            tree = bench.SourceTree(Path(tmp))
        names = tree.called("return FIRST(n);")
        self.assertEqual(names, {"FIRST", "first"})
        needed = tree.needed(names)
        self.assertEqual(needed, {"first.c", "second.c"})  # third gets no parameter of first
        self.assertEqual(tree.with_headers({"main.c"} | needed),
                         {"main.c", "main.h", "sub/deep.h", "first.c", "second.c", "second.h"})


class RunTest(unittest.TestCase):
    """Two fixes of the same mistake in an invented project, from its git history to the result."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inputs = Workspace(Project("some", "lib"), Path(self.tmp.name) / "in")
        self.out = Path(self.tmp.name) / "out"
        repo = self.inputs.repo_dir
        repo.mkdir(parents=True)
        self.git("init", "--quiet")
        broken = "int %s(char *b, int n)\n{\n  read_it(b, n);\n  return 0;\n}\n"
        fixed = broken.replace("read_it(b, n);", "if (read_it(b, n) != n) return 1;")
        states = [(broken % "one", broken % "two"), (fixed % "one", broken % "two"),
                  (fixed % "one", fixed % "two")]
        commits = []
        for day, (one, two) in enumerate(states, 1):
            (repo / "one.c").write_text(one)
            (repo / "two.c").write_text(two)
            self.git("add", ".")
            self.git("commit", "--quiet", "-m", "change", day=day)
            commits.append(self.git("rev-parse", "HEAD").strip())
        self.collected("CVE-1", "one", commits[0], commits[1], broken, fixed)
        self.collected("CVE-2", "two", commits[1], commits[2], broken, fixed)

    def git(self, *args, day=1):
        date = f"2020-01-0{day}T00:00:00Z"
        env = {"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date, "PATH": "/usr/bin:/bin",
               "HOME": self.tmp.name}
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.org"]
        return subprocess.run(["git", "-C", str(self.inputs.repo_dir), *identity, *args], env=env,
                              check=True, capture_output=True, text=True).stdout

    def collected(self, cve, name, parent, commit, pre, post):
        folder = self.inputs.collect_dir / "analyzer" / "final" / cve
        folder.mkdir(parents=True)
        for side, code in (("pre", pre % name), ("post", post % name)):
            (folder / f"{side}.c").write_text(code)
            (folder / f"f-{side}.c").write_text(code)
        (folder / "info.json").write_text(json.dumps({
            "cve": cve, "commit": commit, "parent": parent, "file": f"{name}.c",
            "functions": [{"name": name, "status": "modified", "before": "f-pre.c", "after": "f-post.c"}]}))

    def run_bench(self):
        with mock.patch.object(joern, "parse", side_effect=fake_parse) as parse, \
                mock.patch.object(joern, "export", side_effect=fake_export):
            result = bench.run(self.inputs, self.out)
        return *result, parse.call_count

    def test_gate_and_cross_bug(self):
        before = self.git("status", "--short", "--branch")
        gate, cross, built = self.run_bench()
        self.assertEqual([(r["cve"], r["pass"]) for r in gate], [("CVE-1", True), ("CVE-2", True)])
        self.assertEqual([(r["cve"], r["earlier_rules"], r["found"]) for r in cross],
                         [("CVE-1", 0, False), ("CVE-2", 1, True)])
        self.assertEqual(cross[1]["found_by"][0]["rule"], "CVE-1#1")
        self.assertTrue(cross[1]["found_by_passing_rule"])
        self.assertEqual(bench.load_gate(self.out / "gate.json").keys(), {"CVE-1#1", "CVE-2#1"})
        self.assertEqual(built, 4)
        self.assertEqual(self.git("status", "--short", "--branch"), before)
        text = bench.report({"some/lib": (gate, cross)})
        self.assertIn("some/lib", text)

        again = self.run_bench()
        self.assertEqual(again, (gate, cross, 0))  # nothing changed: the graphs are reused

    def test_rules_are_learned_again_when_fixes_change(self):
        self.run_bench()
        info = self.inputs.collect_dir / "analyzer" / "final" / "CVE-2" / "info.json"
        info.unlink()
        self.assertEqual([r["cve"] for r in self.run_bench()[0]], ["CVE-1"])

    def test_exporter_change_rebuilds(self):
        self.run_bench()
        script = Path(self.tmp.name) / "export.sc"
        script.write_text("changed")
        with mock.patch.object(joern, "EXPORT_SCRIPT", script):
            self.assertEqual(self.run_bench()[2], 4)


class TypesTest(unittest.TestCase):
    def test_types_survive_being_stored(self):
        types = values.Types()
        values.add_types(types, "typedef unsigned int u32; struct a { u32 n; }; u32 size(const char *p);")
        stored = values.Types.from_json(json.loads(json.dumps(types.to_json())))
        self.assertEqual(vars(stored), vars(types))
        self.assertEqual(stored.resolve("u32"), types.resolve("unsigned int"))


if __name__ == "__main__":
    unittest.main()
