"""Stage 1, collect: find a project's past CVEs and the commits that fixed them.

Two sources, as in the SimCall paper:
  - NVD: CVEs whose references link to a commit in the project's GitHub repository.
  - git history: commits whose message names a CVE.
For every CVE, one fix commit is picked. CVE-Datasets-Analyzer then downloads the code
before and after each fix and extracts the changed functions.
"""

import json
import logging
import re
from dataclasses import dataclass, field

from . import git
from .nvd import cached_search, commit_references

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
SOURCE_EXTENSIONS = (".c", ".cc", ".cpp", ".cxx")  # same as CVE-Datasets-Analyzer
TEST_DIRS = {"test", "tests", "testing", "testsuite", "unittests"}
REVERT_RE = re.compile(r"^\s*Revert\b")


@dataclass
class Candidate:
    cve: str
    commits: dict = field(default_factory=dict)  # full hash -> set of sources ("nvd", "git")
    unresolved: set = field(default_factory=set)  # NVD hashes the repository doesn't have
    chosen: str | None = None
    reason: str | None = None

    def add(self, sha, source):
        self.commits.setdefault(sha, set()).add(source)


def find_in_git(repo_dir):
    """CVE -> set of commits whose message names it. Reverts are left out."""
    found = {}
    for sha, message in git.commit_messages(repo_dir):
        if REVERT_RE.match(message):
            continue
        for cve in {m.upper() for m in CVE_RE.findall(message)}:
            found.setdefault(cve, set()).add(sha)
    return found


def find_in_nvd(records, project):
    """CVE -> set of commit hashes (possibly abbreviated) from its NVD references."""
    found = {}
    for record in records:
        if record.get("vulnStatus") == "Rejected":
            continue
        commits = commit_references(record, project)
        if commits:
            found[record["id"]] = commits
    return found


def merge(nvd_found, git_found, repo_dir):
    candidates = {}
    for cve, shas in nvd_found.items():
        candidate = candidates.setdefault(cve, Candidate(cve))
        for short in shas:
            full = git.resolve_commit(repo_dir, short)
            if not full:
                candidate.unresolved.add(short)
            elif git.is_merge(repo_dir, full):
                # NVD often links the merge of the pull request that fixed the CVE.
                for sha in git.merged_commits(repo_dir, full):
                    candidate.add(sha, "nvd")
            else:
                candidate.add(full, "nvd")
    for cve, shas in git_found.items():
        candidate = candidates.setdefault(cve, Candidate(cve))
        for sha in shas:
            candidate.add(sha, "git")
    return [candidates[cve] for cve in sorted(candidates, key=_cve_sort_key)]


def choose_commit(candidate, repo_dir):
    """Pick the one commit that fixed the CVE, or set a reason why none can be picked.

    A fix commit must change a C/C++ source file outside the tests. If several do, prefer
    those on the default branch (backports to release branches repeat the same fix), then
    those NVD links to. Commits with the very same change count as one: the oldest is kept.
    """
    if not candidate.commits:
        candidate.reason = "fix commit not in repository: " + ", ".join(sorted(candidate.unresolved))
        return
    fixes = [sha for sha in candidate.commits
             if not git.is_merge(repo_dir, sha)
             and any(is_source(f) for f in git.changed_files(repo_dir, sha))]
    if not fixes:
        candidate.reason = "no fix commit changes a C/C++ source file"
        return
    for prefer in (lambda sha: git.default_branch_contains(repo_dir, sha),
                   lambda sha: "nvd" in candidate.commits[sha]):
        if len(fixes) > 1:
            fixes = [sha for sha in fixes if prefer(sha)] or fixes
    if len(fixes) > 1 and len({git.patch_id(repo_dir, sha) for sha in fixes}) == 1:
        fixes = [min(fixes, key=lambda sha: git.commit_time(repo_dir, sha))]
    if len(fixes) > 1:
        candidate.reason = "several fix commits: " + ", ".join(sorted(sha[:12] for sha in fixes))
        return
    candidate.chosen = fixes[0]


def is_source(path):
    """A C/C++ source file that isn't part of the tests."""
    parts = path.lower().split("/")
    return (path.endswith(SOURCE_EXTENSIONS)
            and not any(p in TEST_DIRS for p in parts[:-1])
            and not parts[-1].startswith("test_"))


def collect(workspace, keywords, nvd_search, refresh_nvd=False):
    """Clone the project and pick a fix commit for each of its CVEs. Writes the analyzer's
    input (all_result.json) and returns the candidates."""
    project, out = workspace.project, workspace.collect_dir
    out.mkdir(parents=True, exist_ok=True)

    log.info("Cloning %s", project.clone_url)
    git.clone_or_update(project.clone_url, workspace.repo_dir)

    records = []
    for keyword in keywords:
        log.info("Searching NVD for %r", keyword)
        records += cached_search(nvd_search, keyword, out / "cache", refresh=refresh_nvd)
    nvd_found = find_in_nvd(records, project)
    git_found = find_in_git(workspace.repo_dir)
    log.info("Found %d CVEs in NVD and %d in commit messages", len(nvd_found), len(git_found))

    candidates = merge(nvd_found, git_found, workspace.repo_dir)
    for candidate in candidates:
        choose_commit(candidate, workspace.repo_dir)

    _write_outputs(candidates, project, out)
    return candidates


def _write_outputs(candidates, project, out):
    chosen = [c for c in candidates if c.chosen]
    analyzer_input = {c.cve: {"owner": project.owner, "repo-name": project.repo, "commit-hash": c.chosen}
                      for c in chosen}
    (out / "all_result.json").write_text(json.dumps(analyzer_input, indent=1) + "\n")
    (out / "candidates.json").write_text(json.dumps([
        {"cve": c.cve,
         "commits": {sha: sorted(sources) for sha, sources in sorted(c.commits.items())},
         "unresolved": sorted(c.unresolved),
         "chosen": c.chosen,
         "reason": c.reason}
        for c in candidates], indent=1) + "\n")
    (out / "skipped.tsv").write_text("".join(f"{c.cve}\t{c.reason}\n" for c in candidates if c.reason))


def run_analyzer(workspace, max_functions):
    """Run CVE-Datasets-Analyzer on the chosen fix commits: download the code before and
    after each fix, extract the changed functions and label them with NVD data.

    Test files don't count toward its one-source-file rule: many fixes add a regression test.
    """
    from cve_analyzer.__main__ import main as analyzer_main

    out = workspace.collect_dir
    analyzer = out / "analyzer"
    ignore = [arg for d in sorted(TEST_DIRS) for arg in ("--ignore-files", f"**/{d}/**")]
    return analyzer_main([*ignore,
        "all",
        "--dataset", str(out / "all_result.json"),
        "--accepted", str(analyzer / "accepted_cves.txt"),
        "--output", str(analyzer / "final"),
        "--cache", str(out / "cache"),
        "--export-file", str(analyzer / "dataset.jsonl"),
        "--max-hunks", "0",  # call-site fixes often touch several places in a file
        "--max-functions", str(max_functions),
    ])


def _cve_sort_key(cve):
    _, year, number = cve.split("-")
    return int(year), int(number)
