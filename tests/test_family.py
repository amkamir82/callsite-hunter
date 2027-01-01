import tempfile
import unittest
from collections import Counter
from pathlib import Path

from callsite_hunter import family, scan

CODE = """
int get_block(void *buf, int size, struct io *io) { return io->get(io, buf, size); }
int put_block(const void *buf, int size, struct io *io) { return io->put(io, buf, size); }
void put_blocks(const void *buf, int size, struct io *io) { io->put(io, buf, size); }
int show_total(const char *title, int size) { return size; }
struct item *next_item(struct list *l) { if (l->at == l->end) return NULL; return l->at; }
struct item *last_item(struct list *l) { if (l == NULL) return NULL; return l->end; }
struct item *prior_item(struct list *l) { if (l == NULL) return NULL; if (!l->at) return (struct item *) NULL;
    return l->at; }
void f(struct io *io, struct list *l) { char b[4]; get_block(b, 4, io); put_block(b, 4, io);
    put_blocks(b, 4, io); show_total(b, 4); next_item(l); last_item(l); prior_item(l); }
"""


def rule(callee, operator, other):
    return {"id": "CVE-1#1", "cve": "CVE-1", "type": "I", "callee": callee, "file": "a.c", "function": "f",
            "check": {"value": {"kind": "return"}, "operator": operator, "compared_to": other}}


class FamilyTest(unittest.TestCase):
    def similar(self, *rules):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text(CODE)
            return family.carried_over(rules, Path(tmp))

    def test_opposite_direction(self):
        # not the void variant, and not a function with one sign only
        [new] = self.similar(rule("get_block", "!=", {"kind": "argument", "index": 1, "text": "n"}))
        self.assertEqual((new["id"], new["callee"]), ("CVE-1#1~put_block", "put_block"))
        self.assertEqual(new["check"]["compared_to"]["index"], 1)
        self.assertIn("opposite directions", new["similar_to"]["signs"])

    def test_returns_null_only_for_null(self):
        found = self.similar(rule("next_item", "==", {"kind": "expression", "text": "(struct item *) NULL"}))
        self.assertEqual([r["callee"] for r in found], ["prior_item"])

    def test_rules_that_say_nothing_about_failure(self):
        self.assertEqual(self.similar(rule("get_block", ">", {"kind": "constant", "text": "712"})), [])

    def test_rule_needs_callers_that_follow_it(self):
        def left(ok, broken, **more):
            sites = [{"pattern": "p", "verdict": "finding", "status": "ignored"} for _ in range(broken)]
            scan._deviance(sites, {"id": "p", **more}, Counter(ok=ok, finding=broken))
            return sum(s["verdict"] == "finding" for s in sites)
        similar = {"similar_to": {"callee": "get_block", "signs": []}}
        self.assertEqual([left(3, 2, **similar), left(2, 2, **similar), left(2, 2)], [2, 0, 2])
