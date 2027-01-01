import tempfile
import unittest
from pathlib import Path
from unittest import mock

from callsite_hunter import scan, shortread
from callsite_hunter.workspace import Project, Workspace

READER = "static int get_bytes(struct in *s, void *ptr, size_t len) { return s->read(s, ptr, len); }\n"


class ShortReadTest(unittest.TestCase):
    def rows(self, body, signature="int f(FILE *in, struct in *s, int n)"):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text(READER + signature + " {\n" + body + "\n}\n")
            return [r for r in shortread.scan(Path(tmp)) if r["function"] == "f"]

    def status(self, body, **more):
        [row] = self.rows(body, **more)
        return row["verdict"], row["status"]

    def test_unchecked_and_used(self):
        for body in ("char b[8]; fread(b, 1, 8, in); return b[0];",
                     "char b[8]; (void) fread(b, 8, 1, in); use(b);",
                     "char *b = malloc(n); get_bytes(s, b, n); use(b);",
                     "int got; char b[8]; got = get_bytes(s, b, 8); use(b);",
                     "int x; get_bytes(s, &x, sizeof(x)); return x;",
                     "char b[8]; long at = 0; at += fread(b, 1, 8, in); use(b);"):
            self.assertEqual(self.status(body), ("finding", "short-read"), body)

    def test_count_is_looked_at(self):
        for body in ("char b[8]; if (fread(b, 1, 8, in) != 8) return 1; use(b);",
                     "char b[8]; int k = fread(b, 1, 8, in); if (k < 8) return 1; use(b);",
                     "char b[8]; int k = fread(b, 1, 8, in); switch (k) { case 8: use(b); }",
                     "char b[8]; int k = fread(b, 1, 8, in); use2(b, k);",
                     "char b[8]; return fread(b, 1, 8, in);"):
            self.assertEqual(self.status(body)[0], "ok", body)

    def test_buffer_had_a_value(self):
        for body in ("char b[8] = {0}; fread(b, 1, 8, in); use(b);",
                     "char b[8]; memset(b, 0, 8); fread(b, 1, 8, in); use(b);",
                     "char *b = calloc(n, 1); get_bytes(s, b, n); use(b);",
                     "int x = 0; get_bytes(s, &x, sizeof(x)); return x;"):
            self.assertEqual(self.status(body), ("skip", "initialised"), body)

    def test_buffer_is_not_used(self):
        for body in ("char b[8]; fread(b, 1, 8, in); return 0;",
                     "char *b = malloc(n); fread(b, 1, n, in); free(b);"):
            self.assertEqual(self.status(body), ("skip", "not-used"), body)

    def test_handed_back(self):
        found = self.status("get_bytes(s, out->data, 8); return 0;",
                            signature="int f(struct in *s, struct o *out)")
        self.assertEqual(found, ("finding", "short-read"))

    def test_end_of_file_test_is_a_doubt(self):
        found = self.status("char b[8]; fread(b, 1, 8, in); if (feof(in)) return 1; use(b);")
        self.assertEqual(found, ("weak", "end-tested"))

    def test_code_that_is_not_built(self):
        self.assertEqual(self.rows("char b[8];\n#if 0\nfread(b, 1, 8, in);\n#endif\nuse(b);"), [])
        [row] = self.rows("char b[8];\n#if 0\n#else\n#ifdef TRIAL\nfread(b, 1, 8, in);\n#endif\n#endif\n"
                          "use(b);")
        self.assertEqual((row["line"], row["built_if"]), (7, ["else of: if 0", "ifdef TRIAL"]))

    def test_readers(self):
        code = ("size_t put_bytes(struct o *s, void *p, size_t n) { return 0; }\n"
                "void read_it(struct o *s, void *p, size_t n) { }\n"
                "int read_name(struct o *s, const char *p, size_t n) { return 0; }\n"
                "int get_word(const char *s, const char **end, size_t n, char *word) { return 0; }\n"
                "int f(struct o *s) { char b[8]; get_word(s, s, 8, b); put_bytes(s, b, 8);\n"
                "read_it(s, b, 8); read_name(s, b, 8); use(b); }")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text(code)
            self.assertEqual(shortread.scan(Path(tmp)), [])


class ScanTest(unittest.TestCase):
    def test_project_without_learned_rules(self):
        code = "int f(FILE *in) { char b[8]; fread(b, 1, 8, in); return b[0]; }\n"
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Workspace(Project("o", "r"), tmp)
            (workspace.scan_dir / "src").mkdir(parents=True)
            (workspace.scan_dir / "src" / "a.c").write_text(code)
            with mock.patch.object(scan, "prepare_source", return_value="c0"):
                _, summary, [found] = scan.scan(workspace)
            self.assertEqual((found["line"], found["patterns"], found["cves"]), (1, ["SHORT-READ:fread"], []))
            self.assertEqual(summary[0][0], "SHORT-READ:fread")

    def test_work_is_shared_by_processes(self):
        rows = scan._in_processes(lambda part, parts: [part, part + parts], 3)
        self.assertEqual(sorted(rows), list(range(6)))
