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
    """Build the CPG and export the functions that call the callees; reuse earlier results."""
    out = workspace.scan_dir
    cpg, exported, meta_path, log_path = out / "cpg.bin", out / "graph.json", out / "graph.meta.json", \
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
        joern.export(cpg, callees, exported, log_path)
        meta.update(callees=sorted(callees), exporter=script)
    meta_path.write_text(json.dumps(meta) + "\n")
    return graph.load(exported)


def scan(workspace, refresh=False):
    patterns = json.loads((workspace.select_dir / "patterns.json").read_text())
    if not patterns:
        raise ValueError("stage 2 found no patterns; nothing to scan for")
    workspace.scan_dir.mkdir(parents=True, exist_ok=True)
    commit = prepare_source(workspace)
    methods = build_graph(workspace, commit, {p["callee"] for p in patterns}, refresh)

    constants = joern.constant_macros(workspace.scan_dir / "src")
    exits_path = workspace.select_dir / "exits.json"
    exits = set(json.loads(exits_path.read_text())) if exits_path.exists() else set()
    exits |= csyntax.DEFAULT_EXITS
    other = load_definitions(workspace, commit, _called_functions(methods, patterns))
    for m in methods + other:
        m.constants = constants
        m.exits = exits
    definitions = {}
    for m in methods + other:  # a function may be defined twice (#ifdef variants): keep the biggest
        if m.name not in definitions or len(m.nodes) > len(definitions[m.name].nodes):
            definitions[m.name] = m

    sites, summary = [], []
    for pattern in patterns:
        counts = Counter()
        callee = definitions.get(pattern["callee"])
        for m in methods:
            for call in m.calls(pattern["callee"]):
                verdict = match.check(m, call, pattern, callee, definitions.get)
                counts[verdict["verdict"]] += 1
                sites.append({
                    "pattern": pattern["id"], "cve": pattern["cve"], "type": pattern["type"],
                    "callee": pattern["callee"], "file": m.file, "line": m.node(call).get("line"),
                    "function": m.name, "code": m.code(call),
                    "learned_from": _learned_from(pattern, m),
                    **verdict,
                })
        _deviance(sites, pattern, counts)
        summary.append((pattern["id"], pattern["type"], pattern["callee"], counts))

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


def _called_functions(methods, patterns):
    """Functions called next to a type I callee: a checked value may be handed to one of them,
    and their own checks count (callee summary)."""
    callees = {p["callee"] for p in patterns if p["type"] == "I"}
    names = set()
    for m in methods:
        if any(m.calls(c) for c in callees):
            names |= {m.node(c).get("name") for c in m.calls() if not m.is_operator(c)}
    return sorted(n for n in names if n)


def load_definitions(workspace, commit, names):
    """Graphs of the project's own definitions of these functions, exported once and cached."""
    out = workspace.scan_dir
    path, meta_path = out / "definitions.json", out / "definitions.meta.json"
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
