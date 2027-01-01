"""Benchmark: does the tool find the bugs it learned from, and later bugs it did not?

Two tests on past versions of a project, both on public CVEs that are already fixed:

  gate       every rule is matched on the code just before and just after its own fix. It passes
             only if the call the fix repaired is flagged before and quiet after. A hit elsewhere
             in the file doesn't count.
  cross-bug  every fix is hidden in turn, and only the rules of earlier fixes are used on the code
             before it. Is the call that was fixed later found?

Rules are learned afresh from the collected fixes, and matching uses match.check as the scan does,
so the result follows the current select.py and match.py. The graphs of the past versions are the
slow part. They hold every definition the changed functions can need, whatever the rules are, and
are cached: a change to learning or matching needs no Joern run.
"""

import difflib
import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import constants, csyntax, git, graph, match, scan, values
from . import select as select_stage
from .backends import joern

log = logging.getLogger(__name__)

SIDES = ("before", "after")
CONTEXTS = ("near", "file", "whole")
FLAGGED = ("finding", "weak")  # the verdicts the scan reports as findings
DEFINITION_DEPTH = 3  # how far the exporter follows a parameter that is handed on


# ---------------------------------------------------------------- past versions


def source_blobs(repo, commit):
    """{path: blob hash} of the C/C++ files of a commit."""
    blobs = {}
    for entry in git.run(repo, "ls-tree", "-r", "-z", commit).split("\0"):
        meta, _, path = entry.partition("\t")
        if Path(path).suffix.lower() in joern.SOURCE_SUFFIXES and meta.split()[1] == "blob":
            blobs[path] = meta.split()[2]
    return blobs


def read_blobs(repo, hashes):
    """{hash: content}. The clones are partial: missing blobs are fetched in one request instead
    of one by one. This adds objects to the clone, but touches no branch and no working tree."""
    hashes = sorted(set(hashes))
    known = _git_input(repo, ["cat-file", "--batch-check"], hashes, {"GIT_NO_LAZY_FETCH": "1"}).decode()
    missing = [line.split()[0] for line in known.splitlines() if line.endswith(" missing")]
    if missing:
        log.info("Fetching %d old source files", len(missing))
        _git_input(repo, ["-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--quiet", "--no-tags",
                          "--no-write-fetch-head", "--filter=blob:none", "--stdin"], missing)
    data, contents, at = _git_input(repo, ["cat-file", "--batch"], hashes), {}, 0
    for sha in hashes:
        end = data.index(b"\n", at)
        size = int(data[at:end].split()[2])
        contents[sha] = data[end + 1:end + 1 + size]
        at = end + size + 2
    return contents


def _git_input(repo, args, lines, env=None):
    result = subprocess.run(["git", "-C", str(repo), *args], input="\n".join([*lines, ""]).encode(),
                            capture_output=True, env={**os.environ, **(env or {})})
    if result.returncode != 0:
        raise git.GitError(f"git {' '.join(args[:3])}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def write_sources(repo, commit, folder):
    blobs = source_blobs(repo, commit)
    contents = read_blobs(repo, blobs.values())
    for path, sha in blobs.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents[sha])


# ---------------------------------------------------------------- which files a function needs

INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)
NAME_CALLED_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
DEFINITION_RE = re.compile(r"\b([A-Za-z_]\w*)[ \t]*\(((?:[^;{}()]|\([^;{}()]*\))*)\)"
                           r"(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*\{")
NOT_FUNCTIONS = {"if", "for", "while", "switch", "return", "sizeof", "defined", "do", "else"}


class SourceTree:
    """The C files of one version: which file defines a function, and which headers a file uses."""

    def __init__(self, root):
        self.code = {str(p.relative_to(root)): p.read_text(errors="replace")
                     for p in sorted(root.rglob("*")) if p.suffix.lower() in joern.SOURCE_SUFFIXES}
        self.by_name, self.defined, self.macros = {}, {}, {}
        for path, code in self.code.items():
            self.by_name.setdefault(Path(path).name, []).append(path)
            for found in DEFINITION_RE.finditer(code):
                if found[1] not in NOT_FUNCTIONS:
                    self.defined.setdefault(found[1], []).append((path, found.start()))
            for name, body in csyntax._MACRO_RE.findall(code):
                self.macros.setdefault(name, set()).update(NAME_CALLED_RE.findall(body))

    def called(self, code):
        """Names a piece of code calls, also through function-like macros."""
        names, frontier = set(), set(NAME_CALLED_RE.findall(code))
        while frontier:
            names |= frontier
            frontier = {n for m in frontier for n in self.macros.get(m, ())} - names
        return names - NOT_FUNCTIONS

    def handed_on(self, name):
        """Functions that a definition of name hands one of its parameters to."""
        found = set()
        for path, start in self.defined.get(name, []):
            code = self.code[path]
            end = code.find("\n}", start)
            header = DEFINITION_RE.match(code, start)
            parameters = set(re.findall(r"\w+", header[2]))
            for call in csyntax.calls(csyntax.parse("int " + code[start:end + 2 if end > 0 else None])):
                if parameters & set(csyntax.arguments(call)):
                    found.add(csyntax.callee_name(call))
        return found

    def needed(self, names):
        """Files that define these functions, or functions they hand a parameter on to."""
        files, seen, frontier = set(), set(), set(names)
        for _ in range(DEFINITION_DEPTH + 1):
            seen |= frontier
            files |= {path for n in frontier for path, _ in self.defined.get(n, [])}
            frontier = {n for name in frontier for n in self.handed_on(name)} - seen
        return files

    def with_headers(self, files):
        """The files and every project header they include, directly or not."""
        found, frontier = set(), set(files)
        while frontier:
            found |= frontier
            frontier = {path for f in frontier for inc in INCLUDE_RE.findall(self.code[f])
                        for path in self.by_name.get(Path(inc).name, [])} - found
        return found


# ---------------------------------------------------------------- graphs of past versions


@dataclass
class Version:
    """The graph of a fix's changed functions, and what they call, on one side of the fix."""
    methods: list
    exits: set
    pointers: dict = None  # struct member -> functions assigned to it

    def __post_init__(self):
        self.definitions = scan.Definitions(self.pointers)
        for m in self.methods:
            m.exits = self.exits
            self.definitions.add(m)

    def check(self, m, call, rule):
        return dict(match.check(m, call, rule, self.definitions(rule["callee"]),
                                self.definitions))


def _sha(*parts):
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part if isinstance(part, bytes) else str(part).encode())
        digest.update(b"\0")
    return digest.hexdigest()[:16]


@contextmanager
def _locked(path):
    """Hold a lock file shared with other Joern users (the same lock as flock(1))."""
    if path is None:
        yield
        return
    with open(path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


class Graphs:
    """Builds the graphs of past versions and keeps them."""

    def __init__(self, repo, folder, context="near", lock=None):
        self.repo, self.folder, self.context, self.lock = repo, folder, context, lock

    def version(self, commit, file, functions):
        """The version of file at commit; functions: {name: code} of the changed functions."""
        key = _sha(commit, file, *sorted(functions), self.context)
        out = self.folder / f"{commit[:12]}-{key}"
        facts, exported = out / "facts.json", out / "graph.jsonl"
        facts_key = _sha(Path(csyntax.__file__).read_bytes(), Path(constants.__file__).read_bytes(),
                         Path(joern.__file__).read_bytes(), Path(values.__file__).read_bytes())
        graph_key = _sha(joern.EXPORT_SCRIPT.read_bytes())
        stored = json.loads(facts.read_text()) if facts.exists() else {}
        graph_ok = stored.get("graph_key") == graph_key and exported.exists()
        if not graph_ok or stored.get("facts_key") != facts_key:
            out.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                src = Path(tmp) / "all"
                write_sources(self.repo, commit, src)
                stored = {"commit": commit, "file": file, "context": self.context, "facts_key": facts_key,
                          "graph_key": graph_key, "exits": csyntax.exit_names(src),
                          "constants": joern.constant_macros(src)}
                types = values.read_types(src)
                stored.update(types=types.to_json(), pointers={
                    k: sorted(v) for k, v in scan.pointer_targets(src, types.returns).items()})
                if not graph_ok:
                    self._export(src, Path(tmp), exported, file, functions)
            facts.write_text(json.dumps(stored) + "\n")
        methods, types = graph.load(exported), values.Types.from_json(stored["types"])
        for m in methods:
            m.constants, m.types = stored["constants"], types
        return Version(methods, set(stored["exits"]) | csyntax.DEFAULT_EXITS, stored["pointers"])

    def _export(self, src, tmp, exported, file, functions):
        tree = SourceTree(src)
        names = set(functions) | tree.called("\n".join(functions.values()))
        used = src
        if self.context != "whole":
            files = {file} if self.context == "file" else tree.with_headers({file} | tree.needed(names))
            used = tmp / "used"
            for path in files:
                (used / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src / path, used / path)
        log.info("Building the graph of %s (%d files)", exported.parent.name,
                 len(tree.code) if used is src else len(files))
        with _locked(self.lock):
            joern.parse(used, tmp / "cpg.bin", exported.parent / "joern.log", joern.feature_flags(src))
            joern.export(tmp / "cpg.bin", names, exported, exported.parent / "joern.log", mode="definitions")


# ---------------------------------------------------------------- where the repaired call is


@dataclass
class Place:
    """A call in a source file: line, text and its rank among equal calls on that line."""
    line: int
    text: str
    callee: str
    rank: int = 0


def repaired_calls(rule, functions):
    """For each example of the rule: (function name, Place before, Place after). A place is None
    when the call can't be found on that side. functions: [(name, pre, post, pre line offset,
    post line offset)]."""
    places = []
    for example in rule.get("examples") or [rule]:
        name = example.get("function") or rule.get("function")
        found = (name, None, None)
        for function, pre, post, pre_offset, post_offset in functions:
            if function != name:
                continue
            after_calls = csyntax.calls(csyntax.parse(post))
            after = _call_at(after_calls, rule["callee"], example["call"], post_offset)
            if after is None:
                continue
            before_calls = csyntax.calls(csyntax.parse(pre))
            before = same_call(before_calls, after_calls, after)
            found = (name, before and _place(before, before_calls, pre_offset),
                     _place(after, after_calls, post_offset))
            break
        places.append(found)
    return places


def _call_at(calls, callee, wanted, offset):
    """The call the rule describes: same callee and text, nearest to the recorded line."""
    same = [c for c in calls if csyntax.callee_name(c) == callee
            and csyntax.norm(csyntax.text(c)) == csyntax.norm(wanted["text"])]
    return min(same, key=lambda c: abs(csyntax.line(c) + offset - wanted["line"]), default=None)


def same_call(before_calls, after_calls, after):
    """The call before the fix that became `after`. Equal calls are told apart by their order;
    when the fix added or removed one, by the calls around them."""
    key = csyntax.call_key(after)
    before_same = [c for c in before_calls if csyntax.call_key(c) == key]
    after_same = [c for c in after_calls if csyntax.call_key(c) == key]
    if not before_same:  # the fix also edited an argument: the same callee, if that is clear
        name = csyntax.callee_name(after)
        before_same = [c for c in before_calls if csyntax.callee_name(c) == name]
        after_same = [c for c in after_calls if csyntax.callee_name(c) == name]
    if len(before_same) == len(after_same):
        return before_same[_index(after_same, after)]
    matcher = difflib.SequenceMatcher(None, [csyntax.call_key(c) for c in before_calls],
                                      [csyntax.call_key(c) for c in after_calls], autojunk=False)
    position = _index(after_calls, after)
    for a, b, size in matcher.get_matching_blocks():
        if b <= position < b + size:
            return before_calls[a + position - b]
    return None


def _index(calls, call):
    return next(i for i, c in enumerate(calls) if c.start_byte == call.start_byte and
                c.end_byte == call.end_byte)


def _place(call, calls, offset):
    twins = [c for c in calls if csyntax.line(c) == csyntax.line(call)
             and csyntax.call_key(c) == csyntax.call_key(call)]
    return Place(csyntax.line(call) + offset, csyntax.text(call), csyntax.callee_name(call),
                 _index(twins, call))


def find_call(version, file, place):
    """(method, node) of a source call in the graph, or None. A macro use can appear twice, as
    the macro and as the function it expands to: the callee name picks the right one."""
    on_line = [(m, c) for m in version.methods if m.file == file for c in m.calls(place.callee)
               if m.node(c).get("line") == place.line]
    same = [(m, c) for m, c in on_line if graph.norm(m.code(c)) == graph.norm(place.text)] or on_line
    same.sort(key=lambda mc: mc[1])
    return same[min(place.rank, len(same) - 1)] if same else None


# ---------------------------------------------------------------- judging


def judge(version, file, place, rule):
    """The rule's verdict on one source call: {"verdict", "status", "line", ...}."""
    if place is None:
        return {"verdict": "missing", "status": "not-in-source"}
    found = find_call(version, file, place)
    if found is None:
        return {"verdict": "missing", "status": "not-in-graph", "line": place.line, "code": place.text}
    result = version.check(*found, rule)
    return {"verdict": result["verdict"], "status": result["status"], "line": place.line,
            "code": place.text, "detail": result.get("detail", "")}


def reason(before, after):
    """`pass`, or why this call does not show that the rule works."""
    if "missing" in (before["verdict"], after["verdict"]):
        side = "before" if before["verdict"] == "missing" else "after"
        status = before["status"] if side == "before" else after["status"]
        return f"site not found {side}: {status}"
    if before["verdict"] in FLAGGED and after["verdict"] in FLAGGED:
        return f"still flagged after: {after['verdict']}/{after['status']}"
    if before["verdict"] in FLAGGED:
        return "pass"
    if after["verdict"] in FLAGGED:
        return f"flagged only after: {before['verdict']}/{before['status']}"
    kind = "skipped before" if before["verdict"] == "skip" else "ok before"
    return f"{kind}: {before['status']}"


def gate_rule(rule, places, versions, file):
    """One gate row. Its outcome is
      pass      a repaired call is flagged before the fix, and none is flagged after it
      fail      the repaired calls were judged on both sides, and the rule does not do that
      untested  no repaired call could be found on both sides, so nothing is known about the rule
    """
    sites = []
    for function, before_place, after_place in places:
        before = judge(versions["before"], file, before_place, rule)
        after = judge(versions["after"], file, after_place, rule)
        sites.append({"function": function, "before": before, "after": after,
                      "reason": reason(before, after)})
    judged = [s for s in sites if "missing" not in (s["before"]["verdict"], s["after"]["verdict"])]
    loud = [s for s in judged if s["after"]["verdict"] in FLAGGED]
    good = [s for s in judged if s["reason"] == "pass"]
    if loud or good:
        shown = (loud or good)[0]
    else:  # the most common failure, first one on a tie
        common = Counter(s["reason"] for s in judged or sites).most_common(1)[0][0]
        shown = next(s for s in sites if s["reason"] == common)
    outcome = "untested" if not judged else "pass" if good and not loud else "fail"
    return {"rule": rule["id"], "rule_hash": rule_hash(rule), "cve": rule["cve"], "type": rule["type"],
            "callee": rule["callee"], "file": file, "commit": rule["commit"],
            "outcome": outcome, "pass": outcome == "pass", "reason": shown["reason"],
            "before": shown["before"], "after": shown["after"],
            "sites_passed": len(good), "sites_total": len(sites), "sites": sites}


def rule_hash(rule):
    """Identifies the exact rule a gate row is about. It covers every field of the rule as stored
    in patterns.json except `id`, lines and examples included, whatever the order of the keys. It
    does not cover match.py: after a change to matching, run the benchmark again."""
    return _sha(json.dumps({k: v for k, v in rule.items() if k != "id"}, sort_keys=True))


def same_problem(rule, other):
    """Do two rules for one callee ask for the same thing: the return value, the same output
    argument, or a check on at least one common argument?"""
    if rule["type"] != other["type"]:
        return False
    if rule["type"] == "I":
        a, b = rule["check"]["value"], other["check"]["value"]
        return (a["kind"], a.get("index")) == (b["kind"], b.get("index"))
    return bool({c["index"] for c in rule["critical_args"]} & {c["index"] for c in other["critical_args"]})


# ---------------------------------------------------------------- one project


class Fix:
    """A CVE's fix: its rules, changed functions, and where the repaired calls are."""

    def __init__(self, folder, rules):
        self.rules = rules
        self.functions, files = [], {}
        for info, function, pre, post in select_stage.fix_functions(folder):
            self.file = info["file"]
            for side in ("pre", "post"):
                if side not in files:
                    path = folder / (side + Path(info["file"]).suffix)
                    files[side] = path.read_text(errors="replace") if path.exists() else ""
            self.functions.append((function["name"], pre, post, _offset(files["pre"], pre),
                                   _offset(files["post"], post)))
        self.cve, self.commit, self.parent = info["cve"], info["commit"], info["parent"]

    def code(self, side):
        index = 1 if side == "before" else 2
        code = {}
        for function in self.functions:
            code[function[0]] = code.get(function[0], "") + "\n" + function[index]
        return code

    def places(self, rule):
        return repaired_calls(rule, self.functions)


def _offset(file_code, function_code):
    """What to add to a line of the function's code to get the line in the file. The code can
    start with empty lines, which count as lines of it."""
    index = file_code.find(function_code.strip())
    leading = function_code[:len(function_code) - len(function_code.lstrip())].count("\n")
    return file_code[:index].count("\n") - leading if index >= 0 else 0


def learn(inputs, out):
    """Learn the rules with the current select.py, as `select` does, into the benchmark folder.
    Reused while the learning code and the collected fixes are the same."""
    src, saved = inputs.scan_dir / "src", inputs.select_dir / "exits.json"
    if src.is_dir():
        exits = csyntax.exit_names(src)
    else:
        exits = json.loads(saved.read_text()) if saved.exists() else []
    collected = sorted((inputs.collect_dir / "analyzer" / "final").glob("*/info.json"))
    key = _sha(Path(select_stage.__file__).read_bytes(), Path(csyntax.__file__).read_bytes(),
               json.dumps(exits), *(part for p in collected for part in (p.parent.name, p.read_bytes())))
    patterns, marker = out / "patterns.json", out / "patterns.key"
    if not (patterns.exists() and marker.exists() and marker.read_text() == key):
        log.info("Learning rules from %d fixes", len(collected))
        rules = learn_in_parallel([p.parent for p in collected], exits)
        patterns.write_text(json.dumps(rules, indent=1) + "\n")
        marker.write_text(key)
    return json.loads(patterns.read_text())


def learn_in_parallel(cve_dirs, exits):
    """select() on one fix at a time, in several processes: long functions take minutes. The
    result is the same as in one go, because select() treats every CVE on its own."""
    with ProcessPoolExecutor() as pool:
        found = pool.map(_learn_one, cve_dirs, [exits] * len(cve_dirs))
        return sorted((rule for rules in found for rule in rules), key=lambda r: r["id"])


def _learn_one(cve_dir, exits):
    with tempfile.TemporaryDirectory() as tmp:
        final = Path(tmp) / "analyzer" / "final"
        final.mkdir(parents=True)
        (final / cve_dir.name).symlink_to(cve_dir.resolve(), target_is_directory=True)
        select_stage.select(Path(tmp), Path(tmp) / "out", exits)
        return json.loads((Path(tmp) / "out" / "patterns.json").read_text())


def run(inputs, out, context="near", lock=None):
    """Benchmark one project. inputs: a workspace with collected fixes and the clone, only read.
    out: folder for the results. Returns (gate rows, cross-bug rows)."""
    out.mkdir(parents=True, exist_ok=True)
    rules = learn(inputs, out)
    graphs = Graphs(inputs.repo_dir, out / "graphs", context, lock)
    fixes = {}
    for rule in rules:
        fixes.setdefault(rule["cve"], []).append(rule)
    fixes = [Fix(inputs.collect_dir / "analyzer" / "final" / cve, own) for cve, own in fixes.items()]
    history = {f.commit: (git.commit_time(inputs.repo_dir, f.commit), git.patch_id(inputs.repo_dir, f.commit))
               for f in fixes}
    gate, cross = [], []
    for fix in fixes:
        versions = {side: graphs.version(commit, fix.file, fix.code(side))
                    for side, commit in zip(SIDES, (fix.parent, fix.commit), strict=True)}
        gate += [gate_rule(rule, fix.places(rule), versions, fix.file) for rule in fix.rules]
        earlier = [r for r in rules if is_earlier(history[r["commit"]], history[fix.commit])]
        cross.append(cross_bug(fix, earlier, versions))
    passed = {row["rule"] for row in gate if row["pass"]}
    for row in cross:
        row["found_by_passing_rule"] = any(h["rule"] in passed for h in row["found_by"])
    (out / "gate.json").write_text(json.dumps(gate, indent=1) + "\n")
    (out / "cross.json").write_text(json.dumps(cross, indent=1) + "\n")
    return gate, cross


def is_earlier(rule_history, fix_history):
    """(commit time, patch id) pairs: an earlier commit with another change. The same patch on
    another branch would give the answer away."""
    return rule_history[0] < fix_history[0] and rule_history[1] != fix_history[1]


def cross_bug(fix, earlier, versions):
    """Do rules of earlier fixes find a call that this fix repaired?

    found: a rule flags a repaired call before the fix, and is quiet on it after the fix, and
    asks for the same thing as this fix's own rule. Hits that fail one of the last two are kept
    in `other_hits`: the right call for a reason the fix did not address.
    """
    callees = {r["callee"] for r in fix.rules}
    usable = [r for r in earlier if r["callee"] in callees]
    calls = {}
    for own in fix.rules:
        for function, before, after in fix.places(own):
            if before is not None and after is not None:
                key = (own["callee"], before.line, before.rank, before.text)
                calls.setdefault(key, (function, before, after, []))[3].append(own)
    found, other = [], []
    for function, before_place, after_place, own_rules in calls.values():
        for rule in usable:
            if rule["callee"] != before_place.callee:
                continue
            before = judge(versions["before"], fix.file, before_place, rule)
            if before["verdict"] not in FLAGGED:
                continue
            after = judge(versions["after"], fix.file, after_place, rule)
            same = any(same_problem(rule, own) for own in own_rules)
            hit = {"rule": rule["id"], "function": function, "line": before_place.line,
                   "callee": rule["callee"], "before": before["verdict"], "after": after["verdict"],
                   "same_problem": same}
            (found if same and after["verdict"] in ("ok", "skip") else other).append(hit)
    return {"cve": fix.cve, "commit": fix.commit, "file": fix.file, "calls": len(calls),
            "calls_found": len({(h["callee"], h["function"], h["line"]) for h in found}),
            "earlier_rules": len(earlier), "usable_rules": [r["id"] for r in usable],
            "found": bool(found), "found_by": found, "other_hits": other}


# ---------------------------------------------------------------- reading results


def load_gate(path):
    """{rule id: gate row}, for ranking and scanning. Use a row only if its rule_hash equals
    rule_hash(rule): ids are renumbered when learning changes, and one CVE can have several rules
    of the same type for the same callee. A rule without a usable row is untested."""
    return {row["rule"]: row for row in json.loads(Path(path).read_text())}


def summary(gate, cross):
    """The numbers of one project."""
    fixes = {}
    for row in gate:
        fixes[row["cve"]] = fixes.get(row["cve"], False) or row["pass"]
    outcomes = Counter(r["outcome"] for r in gate)
    return {"rules": len(gate), "pass": outcomes["pass"], "fail": outcomes["fail"],
            "untested": outcomes["untested"], "cves": len(fixes),
            "cves_pass": sum(fixes.values()),
            "reasons": dict(Counter(r["reason"] for r in gate if not r["pass"]).most_common()),
            "cross_usable": sum(bool(r["usable_rules"]) for r in cross),
            "cross_found": sum(r["found"] for r in cross),
            "cross_found_by_passing_rule": sum(r["found_by_passing_rule"] for r in cross),
            "cross_other_hits": sum(bool(r["other_hits"]) and not r["found"] for r in cross)}


def rule_key(row):
    """Names a rule across versions of the tool; its number may change."""
    codes = sorted({s["after"].get("code") or s["before"].get("code") or "" for s in row["sites"]})
    return row["cve"], row["type"], row["callee"], csyntax.norm(codes[0] if codes else "")


def compare(old, new):
    """What changed between two gate results: (key, old outcome, new outcome)."""
    def outcomes(rows):
        found = {}
        for row in rows:
            found.setdefault(rule_key(row), []).append("pass" if row["pass"] else row["reason"])
        return {k: sorted(v) for k, v in found.items()}
    a, b = outcomes(old), outcomes(new)
    return [(k, "; ".join(a.get(k, ["no rule"])), "; ".join(b.get(k, ["no rule"])))
            for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)]


def report(results):
    """A short readable table. results: {project name: (gate rows, cross rows)}."""
    lines = [f"{'project':24} {'rules':>5} {'pass':>4} {'fail':>4} {'untested':>8}  {'CVEs':>4} {'pass':>4} "
             f"  cross-bug: {'usable':>6} {'found':>5} {'by passing rule':>15}"]
    totals, reasons = Counter(), Counter()
    for name, (gate, cross) in results.items():
        s = summary(gate, cross)
        reasons.update(s.pop("reasons"))
        totals.update(s)
        lines.append(_row(name, s))
    lines += [_row("total", totals), "", "why rules fail or could not be tested:"]
    lines += [f"  {count:4}  {why}" for why, count in reasons.most_common()]
    return "\n".join(lines)


def _row(name, s):
    return (f"{name:24} {s['rules']:5} {s['pass']:4} {s['fail']:4} {s['untested']:8}  "
            f"{s['cves']:4} {s['cves_pass']:4}              "
            f"{s['cross_usable']:6} {s['cross_found']:5} {s['cross_found_by_passing_rule']:15}")
