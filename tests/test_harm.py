import tempfile
import unittest
from pathlib import Path

from callsite_hunter.harm import HIGH, LOW, MEDIUM, Harm


class HarmTest(unittest.TestCase):
    def level(self, body, callee="lookup", status="stored-unchecked", **more):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text("int f(struct s *s, int n) {\n" + body + "\n}\n")
            return Harm(Path(tmp)).of({"file": "a.c", "line": 2, "callee": callee, "type": "I",
                                       "status": status, "patterns": ["CVE-1#1"], **more})[0]

    def test_used_in_memory_access(self):
        for body in ("p = lookup(s); return p->next;", "p = lookup(s); return *p;",
                     "p = lookup(s); p[0] = 1;",
                     "i = lookup(s); return table[i + 1];", "k = lookup(s); b = malloc(k * 4);",
                     "lookup(s, &k); memcpy(b, s, (size_t) k);"):
            self.assertEqual(self.level(body), HIGH, body)

    def test_nothing_depends_on_it(self):
        self.assertEqual(self.level("lookup(s);", status="ignored"), LOW)
        self.assertEqual(self.level("p = lookup(s); return 0;"), LOW)
        self.assertEqual(self.level("p = lookup(s); p = other(s); return p->next;"), LOW)
        self.assertEqual(self.level("p = free_list(s); return p->next;", callee="free_list"), LOW)

    def test_other_uses(self):
        self.assertEqual(self.level("k = lookup(s); return k;"), MEDIUM)
        self.assertEqual(self.level("s->k = lookup(s);"), MEDIUM)  # may be used in another function
        self.assertEqual(self.level("return lookup(s);", status="used-unchecked"), MEDIUM)
        self.assertEqual(self.level("lookup(s, n);", type="II", status="missing-guard"), MEDIUM)
