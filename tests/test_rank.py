import json
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import bench, rank
from callsite_hunter.workspace import Project, Workspace


def finding(callee, line, score=0.5, project="a/a", **more):
    return {"project": project, "finding": line, "callee": callee, "file": "lib/x.c", "line": line,
            "function": "read_header", "code": "get(x)", "verdict": "finding",
            "score": score, "follow": 9, "judged": 10, "context": None, **more}


def sites(pattern, ok=0, unchecked=0, weak=0):
    return [{"pattern": pattern, "callee": "get", "verdict": v, "status": "x"}
            for v, n in (("ok", ok), ("finding", unchecked), ("weak", weak), ("skip", 3)) for _ in range(n)]


class ScoreTest(unittest.TestCase):
    def test_wilson_lower_bound(self):
        for follow, judged, expected in ((3, 3, .44), (9, 10, .60), (90, 100, .83), (0, 5, 0), (0, 0, 0)):
            self.assertAlmostEqual(rank.wilson_lower(follow, judged), expected, places=2)

    def measured(self, all_sites, failed=(), **more):
        f = finding("get", 1, patterns=["P#1", "P#2"], **more)
        rank.measure(f, rank.count_sites(all_sites), failed)
        return f

    def test_strongest_rule_counts(self):
        f = self.measured(sites("P#1", 1, 4) + sites("P#2", 19, 1))
        self.assertEqual((f["follow"], f["judged"]), (19, 20))

    def test_a_rule_that_fails_its_own_fix_does_not_count(self):
        both = sites("P#1", 1, 4) + sites("P#2", 19, 1)
        f = self.measured(both, {"P#2"})
        self.assertEqual((f["follow"], f["rule_failed"]), (1, False))
        self.assertTrue(self.measured(both, {"P#1", "P#2"})["rule_failed"])

    def test_fuzzing_results_follow_the_call_not_its_number(self):
        found = [{"file": "x.c", "line": n, "code": "get()"} for n in (5, 9)]
        targets = [{"file": "x.c", "line": 9, "code": "get()", "finding": 1, "verdict": "memory-error"}]
        self.assertEqual(rank.fuzzing_results(found, targets), {2: targets[0]})

    def test_rules_the_benchmark_failed(self):
        rules = [{"id": f"P#{n}", "cve": "P", "type": "I", "callee": f"get{n}"} for n in range(1, 6)]

        def row(n, outcome, reason):
            return {"rule": f"P#{n}", "rule_hash": bench.rule_hash(rules[n - 1]), "outcome": outcome,
                    "reason": reason}

        gate = [row(1, "fail", "ok before: guarded"), row(2, "pass", "pass"),
                row(3, "untested", "site not found before: not-in-graph"),
                row(4, "fail", "ok before: guarded"), row(5, "fail", "still flagged after: unchecked")]
        rules[3]["callee"] = "put"  # number 4 was learned differently since
        self.assertEqual(rank.failed_rules(gate, rules), {"P#1"})

    def test_insufficient_checks_among_the_other_calls(self):
        # for a call without any check, a caller with a doubtful check still shows that one is usual
        some = sites("P#1", 10, 1, 9)
        self.assertEqual(self.measured(some)["follow"], 19)
        self.assertEqual(self.measured(some, verdict="weak")["follow"], 10)
        self.assertEqual(self.measured(some, guard_status="unknown")["follow"], 10)

    def test_context(self):
        for file, function, expected in (("tests/a.c", "f", "test"), ("www/a.c", "f", "documentation"),
                                         ("lib/latest/a.c", "f", None), ("lib/a.c", "info_free", "cleanup"),
                                         ("lib/a.c", "DestroyThing", "cleanup"), ("lib/a.c", "freeze", None)):
            self.assertEqual(rank.context(file, function), expected, (file, function))


class OrderTest(unittest.TestCase):
    def lines(self, findings):
        return [f["line"] for f in rank.order(findings)]

    def test_large_group_does_not_fill_the_list_and_nothing_is_lost(self):
        many = [finding("many", n, 0.9) for n in range(1, 41)]
        few = [finding("few", n, 0.5) for n in (101, 102)]
        self.assertEqual(self.lines(few + many), [1, 2, 3, 4, 5, 101, 102, *range(6, 41)])

    def test_representative(self):
        group = [finding("get", 1, verdict="weak"), finding("get", 2, context="test"), finding("get", 3)]
        ranked = rank.order(group)
        self.assertEqual([f["line"] for f in ranked], [3, 2, 1])
        self.assertIn("1 of 3 findings", ranked[0]["reason"])
        self.assertIn("test code", ranked[1]["reason"])
        self.assertIn("may not be enough", ranked[2]["reason"])

    def test_no_check_comes_before_a_doubtful_check(self):
        found = [finding("a", 1, .9, verdict="weak"), finding("b", 2, .3),
                 finding("c", 3, .8, rule_failed=True)]
        self.assertEqual(self.lines(found), [2, 1, 3])

    def test_harm_moves_a_finding(self):
        found = [finding("a", 1, .9, harm="low", harm_reason="nothing uses the result"),
                 finding("b", 2, .8, verdict="weak", harm="high"), finding("c", 3, .7, harm="medium"),
                 finding("d", 4, .6, harm="high"), finding("e", 5, .9, harm="high", rule_failed=True)]
        ranked = rank.order(found)
        self.assertEqual([f["line"] for f in ranked], [4, 3, 2, 1, 5])
        self.assertIn("nothing uses the result", ranked[3]["reason"])

    def test_errors_and_decisions_move_a_finding(self):
        found = [finding("a", 1, .9, decision="harmless"), finding("b", 2, .8, rule_failed=True),
                 finding("c", 3, .7), finding("d", 4, .6, decision="unclear"),
                 finding("e", 5, 0, error_seen=True)]
        self.assertEqual(self.lines(found), [5, 3, 4, 2, 1])

    def test_every_finding_has_a_reason(self):
        ranked = rank.order([finding("a", 1), finding("b", 2, 0, follow=0, judged=1)])
        self.assertIn("9 of 10 judged calls of a() follow", ranked[0]["reason"])
        self.assertIn("no comparison", ranked[1]["reason"])

    def test_projects_are_ranked_together(self):
        root = Path(tempfile.mkdtemp())
        workspaces = [Workspace(Project("o", name), root) for name in ("one", "two")]
        for w, ok in zip(workspaces, (3, 30), strict=True):
            w.scan_dir.mkdir(parents=True)
            found = {k: v for k, v in finding("get", 7).items() if k not in ("score", "follow", "judged")}
            (w.scan_dir / "findings.json").write_text(json.dumps([{**found, "patterns": ["P#1"]}]))
            aside = {"pattern": "Q#1", "callee": "put", "verdict": "skip", "status": "not-a-rule"}
            (w.scan_dir / "sites.json").write_text(json.dumps([*sites("P#1", ok, 1), aside]))
        ranked, aside = rank.rank_projects(workspaces)
        self.assertEqual([f["project"] for f in ranked], ["o/two", "o/one"])
        text = rank.listing(ranked, aside)
        self.assertIn("| 1 | o/two | `get` | 1 |", text)
        self.assertIn("| o/one | Q#1 | `put` | 0 | 1 |", text)


if __name__ == "__main__":
    unittest.main()
