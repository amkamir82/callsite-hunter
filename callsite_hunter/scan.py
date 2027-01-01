"""Stage 3, graph and scan: check every call site in the project's latest code against the
patterns learned in stage 2.

1. Export the latest commit of the default branch.
2. Build its code property graph with Joern (no build of the project needed).
3. Export the functions that call a pattern's callee into our graph schema.
4. Check each call site against each pattern for that callee (see match.py).
"""

import gc
import hashlib
import json
import logging
import multiprocessing
import os
import re
import shutil
import subprocess
from collections import Counter

from . import csyntax, family, git, graph, match, shortread, values
from .backends import joern

log = logging.getLogger(__name__)

MAX_PROCESSES = 6  # each may copy part of the callee definitions
SMALL_GRAPH = 20_000_000  # bytes; below this, starting processes takes longer than matching


def prepare_source(workspace):
    """Export the latest commit into 3-scan/src. Returns the commit hash."""
    repo, out = workspace.repo_dir, workspace.scan_dir
    commit = git.resolve_commit(repo, "origin/HEAD")
    src, marker = out / "src", out / "src.commit"
    if src.is_dir() and marker.exists() and marker.read_text().strip() == commit:
        return commit
    shutil.rmtree(src, ignore_errors=True)
    src.mkdir(parents=True)
    archive = subprocess.run(["git", "-C", str(repo), "archive", commit], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(src)], input=archive.stdout, check=True)
    marker.write_text(commit + "\n")
    return commit


def build_cpg(workspace, commit, refresh=False):
    """Build the code property graph, or reuse the one of this commit. Returns what was built."""
    out = workspace.scan_dir
    cpg, meta_path = out / "cpg.bin", out / "graph.meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    defines = joern.feature_flags(out / "src")
    if refresh or meta.get("commit") != commit or meta.get("defines") != defines or not cpg.exists():
        log.info("Building the code property graph of %s with %d feature flags on (takes a few minutes)",
                 commit[:12], len(defines))
        cpg.unlink(missing_ok=True)
        joern.parse(out / "src", cpg, out / "joern.log", defines)
        meta = {"commit": commit, "defines": defines}
        meta_path.write_text(json.dumps(meta) + "\n")
    return meta


def build_graph(workspace, commit, callees, refresh=False):
    """Export the functions that call the callees; reuse earlier results. Returns the path of
    the exported graph (one function per line)."""
    out = workspace.scan_dir
    exported, meta_path = out / "graph.jsonl", out / "graph.meta.json"
    meta = build_cpg(workspace, commit, refresh)
    script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    if refresh or meta.get("callees") != sorted(callees) or meta.get("exporter") != script \
            or not exported.exists():
        log.info("Exporting functions that call %d functions", len(callees))
        (out / "graph.json").unlink(missing_ok=True)  # the older, single-document format
        joern.export(out / "cpg.bin", callees, exported, out / "joern.log")
        meta.update(callees=sorted(callees), exporter=script)
    meta_path.write_text(json.dumps(meta) + "\n")
    return exported


class Definitions:
    """The project's own functions by name. A call through a pointer goes by the member's name;
    all() gives every function assigned to that member (None for one we have no graph of)."""

    def __init__(self, pointers=None):
        self.methods, self.pointers = {}, pointers or {}

    def add(self, m):  # a function may be defined twice (#ifdef variants): keep the biggest
        if m.name not in self.methods or len(m.nodes) > len(self.methods[m.name].nodes):
            self.methods[m.name] = m

    def __call__(self, name):
        return self.methods.get(name)

    def all(self, name):
        if name in self.methods:
            return [self.methods[name]]
        return [self.methods.get(n) for n in sorted(self.pointers.get(name, ()))]


POINTER_RE = re.compile(r"(?:\.|->)\s*(\w+)\s*=\s*&?\s*(\w+)\s*;")


def pointer_targets(src, functions):
    """Struct member -> functions assigned to it (`h->read = read_file;`) in a source tree."""
    targets = {}
    for path in sorted(src.rglob("*")):
        if path.suffix.lower() in csyntax.SOURCE_SUFFIXES and path.is_file():
            for member, value in POINTER_RE.findall(path.read_text(errors="replace")):
                if value in functions:
                    targets.setdefault(member, set()).add(value)
    return targets


def scan(workspace, refresh=False):
    """Check the latest code against the learned patterns and the built-in rule, which needs no
    CVE. Writes sites.json, findings.json and summary.tsv."""
    learned = workspace.select_dir / "patterns.json"
    patterns = json.loads(learned.read_text()) if learned.exists() else []
    workspace.scan_dir.mkdir(parents=True, exist_ok=True)
    commit = prepare_source(workspace)
    patterns += family.carried_over(patterns, workspace.scan_dir / "src") if patterns else []
    sites, summary = match_patterns(workspace, commit, patterns, refresh) if patterns else ([], [])
    built_in = shortread.scan(workspace.scan_dir / "src")
    sites += built_in
    summary += _built_in_summary(built_in)

    findings = _merge_sites([s for s in sites if s["verdict"] in ("finding", "weak")])
    out = workspace.scan_dir
    (out / "sites.json").write_text(json.dumps(sites, indent=1) + "\n")
    (out / "findings.json").write_text(json.dumps(findings, indent=1) + "\n")
    (out / "summary.tsv").write_text(
        "pattern\ttype\tcallee\tsites\tok\tfinding\tweak\tskip\n"
        + "".join("\t".join(map(str, (pid, t, callee, sum(c.values()), c["ok"], c["finding"],
                                        c["weak"], c["skip"]))) + "\n"
                  for pid, t, callee, c in summary))
    return commit, summary, findings


def _built_in_summary(sites):
    """Rows of the summary for the built-in rule: the functions it has a finding for."""
    counts = {}
    for site in sites:
        counts.setdefault((site["pattern"], site["type"], site["callee"]), Counter())[site["verdict"]] += 1
    return [(*rule, c) for rule, c in sorted(counts.items()) if c["finding"] or c["weak"]]


def match_patterns(workspace, commit, patterns, refresh=False):
    """Match every call of a pattern's callee; returns (sites, summary). Big projects export
    hundreds of MB of graph, so callers are read and matched one at a time; only callee
    definitions stay in memory."""
    callees = {p["callee"] for p in patterns}
    type_one = {p["callee"] for p in patterns if p["type"] == "I"}
    exported = build_graph(workspace, commit, callees, refresh)

    constants = joern.constant_macros(workspace.scan_dir / "src")
    exits_path = workspace.select_dir / "exits.json"
    exits = set(json.loads(exits_path.read_text())) if exits_path.exists() else set()
    exits |= csyntax.DEFAULT_EXITS
    types = values.read_types(workspace.scan_dir / "src")
    definitions = Definitions(pointer_targets(workspace.scan_dir / "src", types.returns))

    def prepare(m):
        m.constants, m.exits, m.types = constants, exits, types
        return m

    # pass 1: keep the definitions (callees and what they hand parameters on to); note which
    # functions the type I callees' values are handed to
    kept, handed = [], set()
    callers = values.CallerRanges(types.private)
    for m in graph.iterate(exported):
        callers.add(prepare(m))
        calling = any(m.calls(c) for c in callees)
        if m.name in callees or not calling:
            kept.append(m)
            for call in m.calls():  # pointers: which functions may this be?
                handed |= definitions.pointers.get(m.node(call).get("name"), set())
        if calling:
            handed |= _handed_to(m, type_one) | _helpers_in_conditions(m, types)
        for pattern in patterns:
            _note_result_test(m, pattern)
    for m in kept + load_definitions(workspace, commit, sorted(handed - {m.name for m in kept})):
        definitions.add(prepare(m))

    # pass 2: match the callers
    def match_part(part, parts):
        rows = []
        for m in graph.iterate(exported, part, parts):
            if any(m.calls(c) for c in callees):
                prepare(m)
                m.entry_ranges = callers.of(m)
                rows += [(m.number, row) for row in _match_method(m, patterns, definitions)]
        return rows

    parts = min(MAX_PROCESSES, os.cpu_count() or 1) if exported.stat().st_size > SMALL_GRAPH else 1
    rows = sorted(_in_processes(match_part, parts), key=lambda r: r[0])  # the same order every time
    sites = [row for _, row in rows]
    counts, order = {p["id"]: Counter() for p in patterns}, {p["id"]: i for i, p in enumerate(patterns)}
    for site in sites:
        counts[site["pattern"]][site["verdict"]] += 1
    sites.sort(key=lambda s: (order[s["pattern"]], s["file"], s["line"] or 0))
    summary = []
    for pattern in patterns:
        _deviance(sites, pattern, counts[pattern["id"]])
        summary.append((pattern["id"], pattern["type"], pattern["callee"], counts[pattern["id"]]))
    return sites, summary


def _match_method(m, patterns, definitions):
    """The calls in one function, each checked against the patterns for its callee."""
    for pattern in patterns:
        callee = definitions(pattern["callee"])
        for call in m.calls(pattern["callee"]):
            yield {"pattern": pattern["id"], "cve": pattern["cve"], "type": pattern["type"],
                   "callee": pattern["callee"], "file": m.file, "line": m.node(call).get("line"),
                   "function": m.name, "code": m.code(call),
                   "learned_from": _learned_from(pattern, m),
                   **({"similar_to": pattern["similar_to"]} if "similar_to" in pattern else {}),
                   **match.check(m, call, pattern, callee, definitions)}


def _in_processes(work, parts):
    """The joined results of work(part, parts) for every part, each in its own process. They are
    forked, so they share what is in memory; a failing part fails the whole."""
    if parts == 1:
        return work(0, 1)
    global _WORK
    _WORK = work
    gc.collect()
    gc.freeze()  # the collector would otherwise touch, and so copy, all shared memory
    try:
        with multiprocessing.get_context("fork").Pool(parts) as pool:
            return [r for rows in pool.starmap(_run_part, [(i, parts) for i in range(parts)]) for r in rows]
    finally:
        gc.unfreeze()
        _WORK = None


_WORK = None  # what the forked processes run


def _run_part(part, parts):
    return _WORK(part, parts)


def _note_result_test(m, pattern):
    """A test of the call's own result protects the values it writes, unless the fixed function
    had that test all along: then the bug was there in spite of it (CVE-2016-10168)."""
    if pattern["type"] != "I" or pattern["check"]["value"]["kind"] != "output" or \
            not _learned_from(pattern, m):
        return
    calls = m.calls(pattern["callee"])
    if calls:
        pattern["check"]["result_test_helps"] = not any(match.result_is_tested(m, c) for c in calls)


def _handed_to(m, callees):
    """Functions m passes a type I callee's value to: its result (`n = f(...)`) or what it
    writes (`f(&n)`). Their own checks count for that value (callee summary)."""
    terms = set()
    for name in callees:
        for call in m.calls(name):
            parent, _ = m.value_parent(call)
            if parent is not None and m.node(parent).get("name") == graph.ASSIGNMENT:
                terms.add(graph.norm(m.code(m.arguments(parent)[0])))
            for arg in m.arguments(call):
                arg = m.strip(arg)
                if m.node(arg).get("name") == graph.ADDRESS_OF and m.arguments(arg):
                    terms.add(graph.norm(m.code(m.arguments(arg)[0])))
                elif m.node(arg)["label"] == "IDENTIFIER":  # a pointer it writes through: `f(p)`, then `*p`
                    terms.add(graph.norm("*" + m.code(arg)))
    names = set()
    if not terms:
        return names
    for call in m.calls():
        if m.is_operator(call) or m.node(call).get("name") in callees:
            continue
        if any(graph.norm(m.code(d)) in terms for a in m.arguments(call) for d in m.descendants(a)):
            names.add(m.node(call).get("name"))
    return names


def _helpers_in_conditions(m, types):
    """The project's functions whose result a condition tests, with an argument that isn't just
    the object at hand: `if (overflows(w, h)) return;` may check w and h for us."""
    names = set()
    for root in m.condition_of:
        for d in m.descendants(root):
            n = m.node(d)
            if n["label"] == "CALL" and not m.is_operator(d) and n.get("name") in types.returns \
                    and match.HELPER_RE.search(n["name"]):
                names.add(n["name"])
    return names


MIN_DEVIANTS = 5
MIN_JUDGED = 10  # with fewer judged call sites there is no "usual" way to call the callee
MIN_FOLLOW = 0.6  # of the calls of a similar function: no fix says that the rule holds for it


def _deviance(sites, pattern, counts):
    """Bugs are deviant behaviour (Engler et al., SOSP 2001): a rule the fix teaches is a rule
    for this callee only if most of its call sites follow it. When most break it, the fix was
    about something specific to its own site, and the other "findings" are not deviations.
    Sites with a guard we can't judge count for neither side: they may follow another rule."""
    own = [s for s in sites if s["pattern"] == pattern["id"]]
    unsure = [s for s in own if s["verdict"] == "weak" and s.get("guard_status") == "unknown"]
    deviants = [s for s in own if s["verdict"] in ("finding", "weak") and s not in unsure]
    follow, broken = counts["ok"], len(deviants)
    if "similar_to" in pattern:
        if follow >= MIN_FOLLOW * (follow + broken):
            return
    elif broken < MIN_DEVIANTS or follow + broken + len(unsure) < MIN_JUDGED or follow >= broken:
        return
    for site in deviants + unsure:
        site["original"] = {"verdict": site["verdict"], "status": site["status"]}
        site.update(verdict="skip", status="not-a-rule",
                    detail=f"only {follow} of {follow + broken} call sites follow this rule"
                           + (f" ({len(unsure)} more can't be judged)" if unsure else "")
                           + f", so missing it is not a deviation here ({site.get('detail', '')})")
    counts["skip"] += broken + len(unsure)
    counts["finding"] = counts["weak"] = 0


def _merge_sites(sites):
    """One finding per call site and problem: the same rule learned from two CVEs (e.g. two
    gdGetBuf fixes) gives the same result twice. The patterns and CVEs are listed together."""
    merged = {}
    for site in sites:
        key = (site["file"], site["line"], site["code"], site["status"])
        if key in merged:
            merged[key]["patterns"].append(site["pattern"])
            merged[key]["cves"] += [site["cve"]] if site["cve"] else []
        else:
            merged[key] = {**site, "patterns": [site["pattern"]],
                           "cves": [site["cve"]] if site["cve"] else []}
            del merged[key]["pattern"], merged[key]["cve"]
    return list(merged.values())


def load_definitions(workspace, commit, names):
    """Graphs of the project's own definitions of these functions, exported once and cached."""
    out = workspace.scan_dir
    path, meta_path = out / "definitions.jsonl", out / "definitions.meta.json"
    script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    wanted = {"commit": commit, "names": names, "exporter": script}
    if not names:
        return []
    if meta != wanted or not path.exists():
        log.info("Exporting %d functions the checked values are passed to", len(names))
        joern.export(out / "cpg.bin", names, path, out / "joern.log", mode="definitions")
        meta_path.write_text(json.dumps(wanted) + "\n")
    return graph.load(path)


def _learned_from(pattern, method):
    """Is this function the one the pattern was learned from (the fixed call site)?"""
    return pattern.get("file") == method.file and pattern.get("function") == method.name or any(
        e.get("function") == method.name for e in pattern.get("examples", [])) and \
        pattern.get("file") == method.file
