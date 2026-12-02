import subprocess
import tempfile
import unittest
from pathlib import Path

from callsite_hunter import git
from callsite_hunter.collect import Candidate, choose_commit, find_in_git, find_in_nvd, merge
from callsite_hunter.nvd import commit_references
from callsite_hunter.workspace import Project


def sh(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


class FakeRepo:
    """A throwaway git repository with an 'origin/HEAD' that points at main."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        sh(self.dir, "init", "-q", "-b", "main")
        sh(self.dir, "config", "user.name", "test")
        sh(self.dir, "config", "user.email", "test@example.com")

    def commit(self, message, files):
        for name, text in files.items():
            path = self.dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            sh(self.dir, "add", name)
        sh(self.dir, "commit", "-q", "-m", message)
        return git.run(self.dir, "rev-parse", "HEAD").strip()

    def publish(self):
        sh(self.dir, "update-ref", "refs/remotes/origin/main", "main")
        sh(self.dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")

    def close(self):
        self._tmp.cleanup()


class ProjectTest(unittest.TestCase):
    def test_parse(self):
        for text in ("libgd/libgd", "https://github.com/libgd/libgd", "https://github.com/libgd/libgd.git",
                     "git@github.com:libgd/libgd.git"):
            self.assertEqual(Project.parse(text), Project("libgd", "libgd"), text)
        with self.assertRaises(ValueError):
            Project.parse("libgd")


class NvdReferencesTest(unittest.TestCase):
    def test_only_commits_of_the_project(self):
        record = {"id": "CVE-2016-6132", "references": [
            {"url": "https://github.com/libgd/libgd/commit/10ef1dca63d62433fda13309b4a228782db823f7"},
            {"url": "https://github.com/LibGD/libgd/pull/12/commits/ABCDEF1234567"},
            {"url": "https://github.com/php/php-src/commit/1111111111111111111111111111111111111111"},
            {"url": "https://github.com/libgd/libgd/issues/247"},
        ]}
        self.assertEqual(commit_references(record, Project("libgd", "libgd")),
                         {"10ef1dca63d62433fda13309b4a228782db823f7", "abcdef1234567"})

    def test_rejected_cves_are_left_out(self):
        url = {"url": "https://github.com/a/b/commit/1234567"}
        records = [{"id": "CVE-2020-1", "vulnStatus": "Rejected", "references": [url]},
                   {"id": "CVE-2020-2", "vulnStatus": "Analyzed", "references": [url]}]
        self.assertEqual(find_in_nvd(records, Project("a", "b")), {"CVE-2020-2": {"1234567"}})


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepo()
        self.base = self.repo.commit("initial", {"gd.c": "int a;\n", "NEWS": "\n"})

    def tearDown(self):
        self.repo.close()

    def test_find_in_git(self):
        fix = self.repo.commit("Fix CVE-2016-6132 and cve-2016-6214", {"gd.c": "int b;\n"})
        revert = self.repo.commit("Revert \"Fix CVE-2016-6132\"", {"gd.c": "int a;\n"})
        found = find_in_git(self.repo.dir)
        self.assertEqual(found, {"CVE-2016-6132": {fix}, "CVE-2016-6214": {fix}})
        self.assertNotIn(revert, found["CVE-2016-6132"])

    def test_merge_resolves_short_hashes(self):
        fix = self.repo.commit("Fix CVE-2021-1", {"gd.c": "int b;\n"})
        candidates = merge({"CVE-2021-1": {fix[:10]}, "CVE-2021-2": {"deadbeef"}},
                           {"CVE-2021-1": {fix}}, self.repo.dir)
        self.assertEqual([c.cve for c in candidates], ["CVE-2021-1", "CVE-2021-2"])
        self.assertEqual(candidates[0].commits, {fix: {"nvd", "git"}})
        self.assertEqual(candidates[1].unresolved, {"deadbeef"})

    def test_choose_needs_a_source_change(self):
        news = self.repo.commit("NEWS for CVE-2021-1", {"NEWS": "fixed\n"})
        fix = self.repo.commit("Fix CVE-2021-1", {"gd.c": "int b;\n"})
        self.repo.publish()
        candidate = Candidate("CVE-2021-1", {news: {"git"}, fix: {"git"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, fix)

    def test_choose_prefers_default_branch_then_nvd(self):
        on_main = self.repo.commit("Fix CVE-2021-1", {"gd.c": "int b;\n"})
        self.repo.publish()
        sh(self.repo.dir, "checkout", "-q", "-b", "release", self.base)
        backport = self.repo.commit("Backport fix for CVE-2021-1", {"gd.c": "int c;\n"})
        candidate = Candidate("CVE-2021-1", {on_main: {"git"}, backport: {"git", "nvd"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, on_main)

        sh(self.repo.dir, "checkout", "-q", "main")
        second = self.repo.commit("More for CVE-2021-1", {"gd.c": "int d;\n"})
        self.repo.publish()
        candidate = Candidate("CVE-2021-1", {on_main: {"git"}, second: {"git", "nvd"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, second)

    def test_test_files_dont_count(self):
        test_only = self.repo.commit("Add a test for CVE-2021-1", {"tests/xbm/bug_501.c": "int t;\n"})
        fix = self.repo.commit("Fix CVE-2021-1", {"src/gd_xbm.c": "int b;\n"})
        self.repo.publish()
        candidate = Candidate("CVE-2021-1", {test_only: {"git"}, fix: {"git"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, fix)

    def test_same_patch_twice_counts_once(self):
        first = self.repo.commit("Fix CVE-2021-1", {"gd.c": "int b;\n"})
        sh(self.repo.dir, "checkout", "-q", "-b", "release", self.base)
        sh(self.repo.dir, "cherry-pick", first)
        picked = git.run(self.repo.dir, "rev-parse", "HEAD").strip()
        sh(self.repo.dir, "checkout", "-q", "main")
        sh(self.repo.dir, "merge", "-q", "--no-edit", "-s", "ours", "release")
        self.repo.publish()
        candidate = Candidate("CVE-2021-1", {first: {"git"}, picked: {"git"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, first)

    def test_nvd_merge_commit_means_its_pull_request(self):
        sh(self.repo.dir, "checkout", "-q", "-b", "fix-branch")
        fix = self.repo.commit("Fix bounds check", {"gd.c": "int b;\n"})
        sh(self.repo.dir, "checkout", "-q", "main")
        self.repo.commit("unrelated", {"NEWS": "x\n"})
        sh(self.repo.dir, "merge", "-q", "--no-ff", "--no-edit", "fix-branch")
        merge_sha = git.run(self.repo.dir, "rev-parse", "HEAD").strip()
        self.repo.publish()
        [candidate] = merge({"CVE-2021-1": {merge_sha}}, {}, self.repo.dir)
        self.assertEqual(candidate.commits, {fix: {"nvd"}})
        choose_commit(candidate, self.repo.dir)
        self.assertEqual(candidate.chosen, fix)

    def test_choose_gives_a_reason(self):
        a = self.repo.commit("Fix CVE-2021-1 part 1", {"gd.c": "int b;\n"})
        b = self.repo.commit("Fix CVE-2021-1 part 2", {"gd.c": "int c;\n"})
        self.repo.publish()
        candidate = Candidate("CVE-2021-1", {a: {"git"}, b: {"git"}})
        choose_commit(candidate, self.repo.dir)
        self.assertIsNone(candidate.chosen)
        self.assertTrue(candidate.reason.startswith("several fix commits"))

        missing = Candidate("CVE-2021-2", unresolved={"deadbeef"})
        choose_commit(missing, self.repo.dir)
        self.assertEqual(missing.reason, "fix commit not in repository: deadbeef")


if __name__ == "__main__":
    unittest.main()
