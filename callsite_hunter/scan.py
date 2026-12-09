"""Stage 3, graph and scan: check every call site in the project's latest code against the
patterns learned in stage 2.

1. Export the latest commit of the default branch.
2. Build its code property graph with Joern (no build of the project needed).
3. Export the functions that call a pattern's callee into our graph schema.
4. Check each call site against each pattern for that callee (see match.py).
"""

import hashlib
import json
import logging
import shutil
import subprocess
from collections import Counter

from . import csyntax, git, graph, match
from .backends import joern

log = logging.getLogger(__name__)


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


def build_graph(workspace, commit, callees, refresh=False):
    """Build the CPG and export the functions that call the callees; reuse earlier results.
    Returns the path of the exported graph (one function per line)."""
    out = workspace.scan_dir
    cpg, exported, meta_path, log_path = out / "cpg.bin", out / "graph.jsonl", out / "graph.meta.json", \
        out / "joern.log"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    defines = joern.feature_flags(out / "src")
    if refresh or meta.get("commit") != commit or meta.get("defines") != defines or not cpg.exists():
        log.info("Building the code property graph of %s with %d feature flags on (takes a few minutes)",
                 commit[:12], len(defines))
        cpg.unlink(missing_ok=True)
        joern.parse(out / "src", cpg, log_path, defines)
        meta = {"commit": commit, "defines": defines}
    script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    if refresh or meta.get("callees") != sorted(callees) or meta.get("exporter") != script \
            or not exported.exists():
        log.info("Exporting functions that call %d functions", len(callees))
        (out / "graph.json").unlink(missing_ok=True)  # the older, single-document format
        joern.export(cpg, callees, exported, log_path)
        meta.update(callees=sorted(callees), exporter=script)
    meta_path.write_text(json.dumps(meta) + "\n")
    return exported


def scan(workspace, refresh=False):
    """Match every call of a pattern's callee. Big projects export hundreds of MB of graph, so
    callers are read and matched one at a time; only callee definitions stay in memory."""
    patterns = json.loads((workspace.select_dir / "patterns.json").read_text())
    if not patterns:
        raise ValueError("stage 2 found no patterns; nothing to scan for")
    workspace.scan_dir.mkdir(parents=True, exist_ok=True)
    commit = prepare_source(workspace)
    callees = {p["callee"] for p in patterns}
    type_one = {p["callee"] for p in patterns if p["type"] == "I"}
    exported = build_graph(workspace, commit, callees, refresh)

    constants = joern.constant_macros(workspace.scan_dir / "src")
    exits_path = workspace.select_dir / "exits.json"
    exits = set(json.loads(exits_path.read_text())) if exits_path.exists() else set()
    exits |= csyntax.DEFAULT_EXITS

    # pass 1: keep the definitions (callees and what they hand parameters on to); note which
    # functions the type I callees' values are handed to
    kept, handed = [], set()
    for m in graph.iterate(exported):
        calling = any(m.calls(c) for c in callees)
        if m.name in callees or not calling:
            kept.append(m)
        if calling:
            handed |= _handed_to(m, type_one)
    other = load_definitions(workspace, commit, sorted(handed - {m.name for m in kept}))
    definitions = {}
    for m in kept + other:  # a function may be defined twice (#ifdef variants): keep the biggest
        m.constants, m.exits = constants, exits
        if m.name not in definitions or len(m.nodes) > len(definitions[m.name].nodes):
            definitions[m.name] = m

    # pass 2: match the callers
    sites, counts = [], {p["id"]: Counter() for p in patterns}
    order = {p["id"]: i for i, p in enumerate(patterns)}
    for m in graph.iterate(exported):
        if not any(m.calls(c) for c in callees):
            continue
        m.constants, m.exits = constants, exits
        for pattern in patterns:
            callee = definitions.get(pattern["callee"])
            for call in m.calls(pattern["callee"]):
                verdict = match.check(m, call, pattern, callee, definitions.get)
                counts[pattern["id"]][verdict["verdict"]] += 1
                sites.append({
                    "pattern": pattern["id"], "cve": pattern["cve"], "type": pattern["type"],
                    "callee": pattern["callee"], "file": m.file, "line": m.node(call).get("line"),
                    "function": m.name, "code": m.code(call),
                    "learned_from": _learned_from(pattern, m),
                    **verdict,
                })
    sites.sort(key=lambda s: (order[s["pattern"]], s["file"], s["line"] or 0))
    summary = []
    for pattern in patterns:
        _deviance(sites, pattern, counts[pattern["id"]])
        summary.append((pattern["id"], pattern["type"], pattern["callee"], counts[pattern["id"]]))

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


MIN_DEVIANTS = 5
MIN_JUDGED = 10  # with fewer judged call sites there is no "usual" way to call the callee


def _deviance(sites, pattern, counts):
    """Bugs are deviant behaviour (Engler et al., SOSP 2001): a rule the fix teaches is a rule
    for this callee only if most of its call sites follow it. When most break it, the fix was
    about something specific to its own site, and the other "findings" are not deviations."""
    deviants = counts["finding"] + counts["weak"]
    if deviants < MIN_DEVIANTS or counts["ok"] + deviants < MIN_JUDGED or counts["ok"] >= deviants:
        return
    for site in sites:
        if site["pattern"] == pattern["id"] and site["verdict"] in ("finding", "weak"):
            site["original"] = {"verdict": site["verdict"], "status": site["status"]}
            site.update(verdict="skip", status="not-a-rule",
                        detail=f"only {counts['ok']} of {counts['ok'] + deviants} call sites follow this "
                               f"rule, so missing it is not a deviation here ({site.get('detail', '')})")
    counts["skip"] += deviants
    counts["finding"] = counts["weak"] = 0


def _merge_sites(sites):
    """One finding per call site and problem: the same rule learned from two CVEs (e.g. two
    gdGetBuf fixes) gives the same result twice. The patterns and CVEs are listed together."""
    merged = {}
    for site in sites:
        key = (site["file"], site["line"], site["code"], site["status"])
        if key in merged:
            merged[key]["patterns"].append(site["pattern"])
            merged[key]["cves"].append(site["cve"])
        else:
            merged[key] = {**site, "patterns": [site["pattern"]], "cves": [site["cve"]]}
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
