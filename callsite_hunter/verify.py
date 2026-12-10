"""Stage 5, verify: fuzz each finding's call site to see whether its problem really happens.

For each finding:
1. pick or generate a harness that reaches its function (harness.py);
2. put a probe at the call site that tells when the CVE fix's condition happens (probe.py);
then, per harness, build with AFL++ and sanitizers, fuzz, and replay every input the fuzzer
kept (fuzz.py). Verdicts:

  no-harness     nothing reaches the function yet: write the harness in harnesses/
  not-reached    the harness never ran the call: needs better seeds or a closer harness
  reached        the call ran, the condition never happened (safe, or needs more fuzzing)
  condition-hit  the condition happens: the code goes on with the value the CVE fix rejects
  memory-error   a sanitizer reported an error after the condition happened (or, for
                 probes without a condition, after the call ran)
"""

import hashlib
import json
import logging
import re
import shutil
from collections import defaultdict

from . import fuzz, harness, probe
from .backends import joern

log = logging.getLogger(__name__)
EVIDENCE_PER_FINDING = 3


def call_graph(workspace, commit):
    out = workspace.scan_dir
    path, meta = out / "callgraph.json", out / "callgraph.meta.json"
    script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    wanted = {"commit": commit, "exporter": script}
    if not path.exists() or not meta.exists() or json.loads(meta.read_text()) != wanted:
        log.info("Exporting the call graph")
        joern.export(out / "cpg.bin", [], path, out / "joern.log", mode="callgraph")
        meta.write_text(json.dumps(wanted) + "\n")
    return harness.CallGraph.load(path)


DECLARED_RE = re.compile(r"callsite-hunter:\s*reaches\s+([\w\s]+?)\s*\*/")


def written_harness(written, function, graph, file=None):
    """A hand-written harness takes over from a generated one (see harness.best_harness): one
    harness can serve many findings. A harness can also say what it reaches, for code the call
    graph misses (`/* callsite-hunter: reaches f g */`). Returns it and the chain, or (None, None)."""
    for path in written:
        declared = {n for m in DECLARED_RE.findall(path.read_text(errors="replace")) for n in m.split()}
        if function in declared:
            return path, [path.stem, function]
    found = harness.best_harness(graph, function, [(p, harness.harness_calls(p) or []) for p in written],
                                 file)
    return found if found else (None, None)


def prepare(workspace, selected=None):
    """Plan harnesses and put probes in a fresh copy of the source. Returns the targets."""
    scan, out = workspace.scan_dir, workspace.verify_dir
    findings = json.loads((scan / "findings.json").read_text())
    patterns = {p["id"]: p for p in json.loads((workspace.select_dir / "patterns.json").read_text())}
    commit = (scan / "src.commit").read_text().strip()
    graph = call_graph(workspace, commit)

    shutil.rmtree(out / "src", ignore_errors=True)
    shutil.copytree(scan / "src", out / "src", symlinks=True)
    (out / "harnesses").mkdir(parents=True, exist_ok=True)

    written = [p for p in sorted((out / "harnesses").iterdir()) if p.suffix in harness.SOURCE_SUFFIXES
               and not p.name.startswith(("todo_", "csh_"))]
    targets, by_file = [], defaultdict(list)
    for number, finding in enumerate(findings, 1):
        if selected and number not in selected:
            continue
        own, chain = written_harness(written, finding["function"], graph, finding["file"])
        plan = ({"kind": "hand-written", "chain": chain} if own
                else harness.plan(out / "src", graph, finding["function"], finding["file"]))
        target = {"finding": number, "file": finding["file"], "line": finding["line"],
                  "function": finding["function"], "code": finding["code"],
                  "status": finding["status"], "cves": finding["cves"], "plan": plan["kind"],
                  "chain": plan.get("chain", [])}
        if plan["kind"] == "existing":
            target["harness"] = _name(plan["file"])
            target["harness_source"] = f"src/{plan['file']}"
        elif plan["kind"] == "generated":
            target["harness"] = f"csh_{plan['entry']}"
            target["harness_source"] = f"harnesses/{target['harness']}.c"
            (out / target["harness_source"]).write_text(plan["code"])
        elif plan["kind"] != "hand-written":
            todo = out / "harnesses" / f"todo_{finding['function']}.c"
            if plan.get("code"):
                todo.write_text(plan["code"])
                target["todo"] = str(todo.relative_to(out))
            target["note"] = plan.get("note", f"write a harness: {todo.relative_to(out)}")
        if own:
            target.update(plan="hand-written", harness=f"own_{own.stem}",
                          harness_source=str(own.relative_to(out)), chain=chain)
        targets.append(target)
        if target.get("harness"):
            pattern = patterns[finding["patterns"][0]]
            by_file[finding["file"]].append((number, finding, pattern))

    probes = {}
    for file, sites in by_file.items():
        for record in probe.instrument(out / "src" / file, sites):
            probes[record["id"]] = record
    for target in targets:
        p = probes.get(target["finding"])
        if p:
            target["probe"] = {k: p[k] for k in ("kind", "condition", "error") if k in p}
    return targets


def verify(workspace, selected=None, seconds=600, jobs=4, focus=False):
    out = workspace.verify_dir
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "verify.log"
    targets = prepare(workspace, selected)
    fuzzed = [t for t in targets if t.get("harness")]
    harnesses = {t["harness"]: t["harness_source"] for t in fuzzed}
    (out / "targets.json").write_text(json.dumps(targets, indent=1) + "\n")
    if not harnesses:
        return targets, []

    for name in harnesses:
        plan = next(t for t in fuzzed if t["harness"] == name)
        own = out / "harnesses" / f"{name.removeprefix('own_')}.seeds"  # with a hand-written harness
        n = harness.seeds(out / "src", {"file": plan["harness_source"].removeprefix("src/"),
                                        "chain": plan["chain"]}, out / "seeds" / name,
                          given=own if own.is_dir() else None)
        log.info("Harness %s: %d seed inputs", name, n)

    focus_functions = None
    if focus:
        focus_functions = {f for t in fuzzed for f in t["chain"]} | {harness.FUZZ_ENTRY}
    log.info("Building %d harnesses with AFL++ (asan and cmplog variants)", len(harnesses))
    fuzz.build(out, harnesses, log_path, jobs=jobs, focus=focus_functions)

    replays = {}
    for name in harnesses:
        log.info("Fuzzing %s for %ds with %d jobs", name, seconds, jobs)
        fuzz.fuzz(out, name, seconds, log_path, jobs=jobs)
        log.info("Replaying the inputs of %s", name)
        fuzz.replay(out, name, log_path)
        replays[name] = fuzz.read_replay(out, name)

    for target in fuzzed:
        judge(target, replays[target["harness"]], out)
        target["fuzzed"] = {"seconds": seconds, "jobs": jobs, "focus": focus}
    other = other_errors(replays, {t["finding"] for t in fuzzed}, out)
    (out / "targets.json").write_text(json.dumps(targets, indent=1) + "\n")
    (out / "other-errors.json").write_text(json.dumps(other, indent=1) + "\n")
    return targets, other


def judge(target, records, out):
    pid = target["finding"]
    reached = [r for r in records if pid in r["reach"]]
    hits = [r for r in records if pid in r["hit"]]
    has_condition = bool((target.get("probe") or {}).get("condition"))
    # With a condition, an error counts once the condition held before it. Without one, the
    # call itself must still be running: its line is on the error's stack.
    errors = [r for r in records if r["error"] and (
        pid in r["error"]["after_hits"] or (not has_condition and _inside(r["error"], target)))]
    target["inputs"] = len(records)
    target["reached_by"] = len(reached)
    target["hit_by"] = len(hits)
    if errors:
        target["verdict"] = "memory-error"
        target["errors"] = _group(errors)
    elif hits:
        target["verdict"] = "condition-hit"
    elif reached:
        target["verdict"] = "reached"
    else:
        target["verdict"] = "not-reached"
    target["evidence"] = _keep(out, f"finding{pid}", (errors or hits)[:EVIDENCE_PER_FINDING])


def _inside(error, target):
    """Did the error happen inside the finding's call (its file and line are on the stack)?"""
    for _, where in error["frames"]:
        m = re.match(r"(.*?):(\d+)(?::\d+)?$", where)
        if m and m[1].endswith("/" + target["file"]) and int(m[2]) == target["line"]:
            return True
    return False


def other_errors(replays, probe_ids, out):
    """Sanitizer errors not explained by a finding: new bugs found on the way, one per place."""
    groups = {}
    for name, records in replays.items():
        for r in records:
            e = r["error"]
            if not e or e["after_hits"]:
                continue
            top = e["frames"][0] if e["frames"] else ("?", "?")
            # one group per kind of error and place: "shift exponent -256" and "-10" are one bug
            key = (re.sub(r"-?\b\d+\b", "N", e["kind"]), top[0], re.sub(r":\d+$", "", top[1]))
            g = groups.setdefault(key, {"kind": e["kind"], "where": f"{top[0]} {top[1]}",
                                        "frames": e["frames"], "harness": name, "inputs": []})
            g["inputs"].append(r)
    result = []
    for i, g in enumerate(groups.values(), 1):
        g["count"] = len(g["inputs"])
        g["evidence"] = _keep(out, f"other{i}", g.pop("inputs")[:EVIDENCE_PER_FINDING])
        result.append(g)
    return result


def _group(records):
    kinds = defaultdict(list)
    for r in records:
        top = r["error"]["frames"][0] if r["error"]["frames"] else ("?", "?")
        kinds[(r["error"]["kind"], f"{top[0]} {top[1]}")].append(r)
    return [{"kind": k, "where": w, "count": len(rs), "frames": rs[0]["error"]["frames"]}
            for (k, w), rs in kinds.items()]


def _keep(out, folder, records):
    """Copy the inputs to evidence/<folder>/ so they survive the next run."""
    dest = out / "evidence" / folder
    shutil.rmtree(dest, ignore_errors=True)
    kept = []
    for i, r in enumerate(records, 1):
        source = out / r["input"]
        if source.is_file():
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, dest / f"input{i}")
            kept.append(str((dest / f"input{i}").relative_to(out)))
    return kept


def _name(path):
    return path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
