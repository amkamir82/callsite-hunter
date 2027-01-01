"""Stage 5, verify: fuzz each finding's call site to see whether its problem really happens.

For each finding:
1. list the harnesses that may reach its function, best first (harness.py);
2. put a probe at the call site that tells when a CVE fix's condition happens (probe.py);
then build with AFL++ and sanitizers, run each harness's seeds to see what it really reaches,
fuzz the best harness per finding, replay every input the fuzzer kept or saved as a crash
(fuzz.py), and give findings that nothing reached a second harness. Every replay counts for
every finding, whichever harness it was meant for. A verdict says only what was observed:

  no-harness        nothing is known to reach the function: write the harness in harnesses/
  no-seeds          not fuzzed: no harness for it has a real input to start from
  no-probe          the call could not be instrumented, so nothing about it was observed
  not-reached       no input ran the call, so nothing was tested
  reached-untested  the call ran, but there was no condition to test
  reached           the call ran and a condition was tested; it did not happen on these inputs
  condition-hit     the condition happened; what the code did with it was not judged
  memory-error      a sanitizer error that is connected to the call (see connection)

With inject=True, calls whose result is not checked are also run once with that call reporting
failure (see inject). Those results are kept apart, under "injected", and never change a verdict.
"""

import hashlib
import json
import logging
import re
import shutil
from collections import defaultdict

from . import csyntax, fuzz, harness, probe
from .backends import joern
from .scan import build_cpg

log = logging.getLogger(__name__)
EVIDENCE_PER_FINDING = 3
ROUNDS = 2  # a finding that the first harness never reaches gets another one
FRAMES = 5  # stack frames kept in a report
INJECTED_INPUTS = 10  # inputs tried per finding with an injected failure
UNDER_FAULT = "under injected fault"


def call_graph(workspace, commit):
    out = workspace.scan_dir
    path, meta = out / "callgraph.json", out / "callgraph.meta.json"
    script = hashlib.sha256(joern.EXPORT_SCRIPT.read_bytes()).hexdigest()[:16]
    wanted = {"commit": commit, "exporter": script}
    if not path.exists() or not meta.exists() or json.loads(meta.read_text()) != wanted:
        if not (out / "cpg.bin").exists():  # a scan without learned rules needs no graph
            build_cpg(workspace, commit)
        log.info("Exporting the call graph")
        joern.export(out / "cpg.bin", [], path, out / "joern.log", mode="callgraph")
        meta.write_text(json.dumps(wanted) + "\n")
    return harness.CallGraph.load(path)


DECLARED_RE = re.compile(r"callsite-hunter:\s*reaches\s+([\w\s]+?)\s*\*/")


def written_harnesses(written, function, graph, file=None):
    """Hand-written harnesses that reach function, best first, as (rank, path, chain): one harness
    can serve many findings. A harness can also say what it reaches, for code the call graph
    misses (`/* callsite-hunter: reaches f g */`); such harnesses come first."""
    declaring = []
    for path in written:
        declared = {n for m in DECLARED_RE.findall(path.read_text(errors="replace")) for n in m.split()}
        if function in declared:
            declaring.append(((-1,), path, [path.stem, function]))
    calls = [(p, harness.harness_calls(p) or []) for p in written if p not in [d[1] for d in declaring]]
    return declaring + harness.ranked_harnesses(graph, function, calls, file)


def written_harness(written, function, graph, file=None):
    """The best of written_harnesses as (path, chain), or (None, None)."""
    found = written_harnesses(written, function, graph, file)
    return found[0][1:] if found else (None, None)


# ---------------------------------------------------------------- plan

def candidates(out, written, graph, finding, names):
    """The harnesses to consider for a finding, best first, and the plan to show when there are
    none. A hand-written harness comes before the project's own, and those before generated ones.
    names: {harness name: source}, shared by all findings, to keep names unique."""
    found = [{"harness": _unique(f"own_{path.stem}", str(path.relative_to(out)), names),
              "plan": "hand-written", "chain": chain, "rank": [0, *rank]}
             for rank, path, chain in written_harnesses(written, finding["function"], graph, finding["file"])]
    plans = harness.plans(out / "src", graph, finding["function"], finding["file"])
    for plan in plans:
        if plan["kind"] == "existing":
            name = _unique(_name(plan["file"]), f"src/{plan['file']}", names)
        elif plan["kind"] == "generated" and not found:
            name = _unique(f"csh_{plan['entry']}", f"harnesses/csh_{plan['entry']}.c", names)
            (out / names[name]).write_text(plan["code"])
        else:
            continue
        kind = 1 if plan["kind"] == "existing" else 2
        found.append({"harness": name, "plan": plan["kind"], "chain": plan["chain"],
                      "rank": [kind, *plan["rank"]]})
    return found, plans[0]


def _unique(name, source, names):
    """A name for this harness: two folders may each have a fuzz.c."""
    base, n = name, 2
    while names.setdefault(name, source) != source:
        name, n = f"{base}_{n}", n + 1
    return name


def choose(target, usable, seeds, reached, chosen=(), exclude=()):
    """The harness to fuzz for a finding, or None, with the reason. In this order: one whose seeds
    already run the call, the better match by name and call graph, more seeds, one that is fuzzed
    anyway. When all of that is equal the harnesses can't be told apart; that is recorded as a
    tie, and the next round tries another one."""
    options = [c for c in target["candidates"] if c["harness"] in usable and c["harness"] not in exclude]
    if not options:
        return None

    def key(c):
        name = c["harness"]
        return (target["finding"] not in reached.get(name, ()), c["rank"], -seeds.get(name, 0),
                name not in chosen)
    best = min(options, key=key)
    ties = sum(key(c) == key(best) for c in options)
    if not key(best)[0]:
        reason = "its seeds run the call"
    elif ties > 1:
        reason = f"tie between {ties} harnesses"
    else:
        reason = "best match"
    return {**best, "choice": reason}


def prepare(workspace, selected=None, inject=False):
    """Plan harnesses and put probes in a fresh copy of the source. Returns the targets and the
    source of each harness."""
    scan, out = workspace.scan_dir, workspace.verify_dir
    findings = json.loads((scan / "findings.json").read_text())
    learned = workspace.select_dir / "patterns.json"
    patterns = {p["id"]: p for p in json.loads(learned.read_text())} if learned.exists() else {}
    exits = workspace.select_dir / "exits.json"
    csyntax.set_exits(json.loads(exits.read_text()) if exits.exists() else [])
    commit = (scan / "src.commit").read_text().strip()
    graph = call_graph(workspace, commit)

    shutil.rmtree(out / "src", ignore_errors=True)
    shutil.copytree(scan / "src", out / "src", symlinks=True)
    (out / "harnesses").mkdir(parents=True, exist_ok=True)

    written = [p for p in sorted((out / "harnesses").iterdir()) if p.suffix in harness.SOURCE_SUFFIXES
               and not p.name.startswith(("todo_", "csh_"))]
    targets, by_file, names, faults = [], defaultdict(list), {}, {}
    for number, finding in enumerate(findings, 1):
        if selected and number not in selected:
            continue
        own = [patterns[p] for p in dict.fromkeys(finding["patterns"]) if p in patterns]
        target = {"finding": number, "file": finding["file"], "line": finding["line"],
                  "function": finding["function"], "callee": finding["callee"],
                  "code": finding["code"], "type": finding["type"],
                  "status": finding["status"], "cves": finding["cves"]}
        target["candidates"], plan = candidates(out, written, graph, finding, names)
        targets.append(target)
        if not target["candidates"]:
            target.update(plan=plan["kind"], chain=[])
            todo = out / "harnesses" / f"todo_{finding['function']}.c"
            if plan.get("code"):
                todo.write_text(plan["code"])
                target["todo"] = str(todo.relative_to(out))
            target["note"] = plan.get("note", f"write a harness: {todo.relative_to(out)}")
            continue
        by_file[finding["file"]].append((number, finding, own))
        locate(target, finding, own, scan / "src")
        if inject:
            target["injected"] = plan_fault(finding, own, graph, scan / "src")
            if target["injected"].get("value"):
                faults[number] = target["injected"]["value"]

    probes = {}
    signatures = {name: defs[0].get("signature", "") for name, defs in graph.functions.items()}
    for file, sites in by_file.items():
        for record in probe.instrument(out / "src" / file, sites, signatures, faults):
            probes[record["id"]] = record
    for target in targets:
        p = probes.get(target["finding"])
        if p:
            target["probe"] = {k: p[k] for k in ("kind", "condition", "conditions", "error") if k in p}
    return targets, names


def locate(target, finding, patterns, src):
    """Note where the call is and where its results go, to connect errors to it."""
    outputs = {p["check"]["value"]["index"] for p in patterns
               if p["type"] == "I" and p["check"]["value"]["kind"] == "output"}
    try:
        target["site"] = probe.describe(_parsed(src / finding["file"]), finding, outputs)
    except probe.ProbeError:
        target["site"] = None


def _parsed(path):
    return csyntax.parse(path.read_bytes().decode(errors="surrogateescape"))


# ---------------------------------------------------------------- run

def verify(workspace, selected=None, seconds=600, jobs=4, focus=False, empty_seed=False, inject=False):
    out = workspace.verify_dir
    out.mkdir(parents=True, exist_ok=True)
    log_path = out / "verify.log"
    targets, sources = prepare(workspace, selected, inject)
    planned = [t for t in targets if t["candidates"]]
    seeds = collect_seeds(out, planned, sources, empty_seed)
    usable = {name for name in sources if seeds[name] or empty_seed}
    replays, missed = {}, []
    if usable:
        focus_functions = None
        if focus:
            focus_functions = {f for t in planned for c in t["candidates"] for f in c["chain"]}
            focus_functions.add(harness.FUZZ_ENTRY)
        log.info("Building %d harnesses with AFL++ (asan and cmplog variants)", len(usable))
        usable = fuzz.build(out, {n: sources[n] for n in sorted(usable)}, log_path, jobs=jobs,
                            focus=focus_functions)
        if not usable:
            raise fuzz.FuzzError(f"no harness builds; see {log_path}")
        replays = fuzz_rounds(out, planned, usable, seeds, seconds, jobs, log_path)
        for name, records in replays.items():
            missed += fuzz.unreproduced(name, records)
    credited = set()
    for target in planned:
        if not target.get("harness"):
            _not_fuzzed(target, seeds, empty_seed, out)
            continue
        credited |= judge(target, replays, out, workspace.scan_dir / "src")
        target["fuzzed"] = {"seconds": seconds, "jobs": jobs, "focus": focus}
        if inject and target["injected"].get("value"):
            log.info("Finding %d: replaying with its call reporting failure", target["finding"])
            inject_failure(target, replays, out, workspace.scan_dir / "src", log_path, jobs)
    other = other_errors(replays, credited, out)
    for i, m in enumerate(missed, 1):
        m["evidence"] = _keep(out, f"unreproduced{i}", [m])
    if missed:
        log.warning("%d saved crashes did not reproduce; see %s", len(missed), out / "unreproduced.json")
    _write(out / "targets.json", targets)
    _write(out / "other-errors.json", other)
    _write(out / "unreproduced.json", missed)
    return targets, other


def _write(path, data):
    path.write_text(json.dumps(data, indent=1) + "\n")


def collect_seeds(out, targets, sources, empty_seed):
    """Seeds per harness: {name: how many real ones}. A harness without any is reported, and only
    used when the user asked for it (empty_seed): zero bytes rarely get past a file's header, so
    fuzzing from them would look like a test without being one."""
    counts = {}
    for target in targets:
        for c in target["candidates"]:
            name = c["harness"]
            if name in counts:
                continue
            own = _seed_folder(out, name)
            counts[name] = harness.seeds(out / "src", {
                "file": sources[name].removeprefix("src/"), "chain": c["chain"]}, out / "seeds" / name,
                given=own if own.is_dir() else None)
            if counts[name]:
                log.info("Harness %s: %d seed inputs", name, counts[name])
            elif empty_seed:
                harness.empty_seed(out / "seeds" / name)
                log.warning("Harness %s has no seeds: starting from zero bytes, as asked", name)
            else:
                log.warning("Harness %s has no seeds and is not used: put some in %s, or pass "
                            "--allow-empty-seed", name, own)
    return counts


def _seed_folder(out, name):
    return out / "harnesses" / f"{name.removeprefix('own_')}.seeds"


def _not_fuzzed(target, seeds, empty_seed, out):
    """No harness of this finding ran: say why."""
    names = [c["harness"] for c in target["candidates"]]
    if not empty_seed and not any(seeds[n] for n in names):
        target["verdict"] = "no-seeds"
        target["note"] = f"no real inputs to start from: add some in {_seed_folder(out, names[0])}"
    else:
        target["verdict"] = "no-harness"
        target["note"] = f"its harnesses do not build: {', '.join(names)}"


def fuzz_rounds(out, targets, usable, seeds, seconds, jobs, log_path):
    """Fuzz the best harness of each finding, then another one for those still not reached.
    Returns {harness: replay records}."""
    reached = {}
    for name in sorted(usable):
        records = fuzz.replay(out, name, fuzz.seed_inputs(out, name), log_path, jobs, folder="seed-replay")
        reached[name] = {pid for r in records for pid in r["reach"]}
    replays = {}
    for number in range(ROUNDS):
        chosen = {}
        for target in targets:
            if any(target["finding"] in r["reach"] for records in replays.values() for r in records):
                continue
            choice = choose(target, usable, seeds, reached, chosen, exclude=replays)
            if choice:
                chosen[choice["harness"]] = True
                target.setdefault("tried", []).append(
                    {"harness": choice["harness"], "choice": choice["choice"]})
        if number and chosen:
            log.info("Trying %d other harnesses for findings that were not reached", len(chosen))
        for name in chosen:
            log.info("Fuzzing %s for %ds with %d jobs", name, seconds, jobs)
            fuzz.fuzz(out, name, seconds, log_path, jobs=jobs)
            log.info("Replaying the inputs of %s", name)
            replays[name] = fuzz.replay(out, name, fuzz.fuzzed_inputs(out, name), log_path, jobs)
    for target in targets:
        _set_harness(target, replays, seeds)
    return replays


def _set_harness(target, replays, seeds):
    """The harness that ran the call most often, else the first one tried."""
    counts = {name: sum(target["finding"] in r["reach"] for r in records)
              for name, records in replays.items()}
    tried = [t["harness"] for t in target.get("tried", [])]
    best = max(counts, key=lambda n: (counts[n], n in tried), default=None)
    name = best if best and counts[best] else tried[0] if tried else None
    if name:
        known = next((c for c in target["candidates"] if c["harness"] == name), None)
        target.update(harness=name, seeds=seeds.get(name), plan=known["plan"] if known else "by chance",
                      chain=known["chain"] if known else [])


# ---------------------------------------------------------------- judge

def judge(target, replays, out, src):
    """Set the target's verdict from the replays {harness: records}. Returns the (harness, input)
    pairs whose sanitizer error this finding explains."""
    pid = target["finding"]
    tried = {t["harness"] for t in target.get("tried", [])}
    records = [(name, r) for name, rs in replays.items() for r in rs
               if name in tried or pid in r["reach"]]
    reached = [r for _, r in records if pid in r["reach"]]
    hits = [r for r in reached if any(p == pid for p, _ in r["hit"])]
    conditions = (target.get("probe") or {}).get("conditions") or []
    for k, c in enumerate(conditions):
        if c["condition"]:
            c["hit_by"] = sum((pid, k) in r["hit"] for r in reached)
    errors = []
    for name, r in records:
        link = connection(r["error"], target, src) if r["error"] else None
        if link:
            errors.append((name, r, link))
    target["inputs"] = len(records)
    target["reached_by"] = len(reached)
    target["hit_by"] = len(hits)
    if (target.get("probe") or {}).get("error"):
        target["verdict"] = "no-probe"
        target["note"] = target["probe"]["error"]
    elif errors:
        target["verdict"] = "memory-error"
        target["errors"] = _group(errors)
    elif hits:
        target["verdict"] = "condition-hit"
    elif reached:
        tested = any(c["condition"] for c in conditions)
        target["verdict"] = "reached" if tested else "reached-untested"
    else:
        target["verdict"] = "not-reached"
    target["evidence"] = _keep(out, f"finding{pid}",
                               ([r for _, r, _ in errors] or hits)[:EVIDENCE_PER_FINDING])
    return {(name, r["input"]) for name, r, _ in errors}


def connection(error, target, src, failed=False):
    """What ties a sanitizer error to a finding's call, in words, or None. Happening later is not
    enough: the error must come after the condition (after the call, if there was nothing to
    test) and one of these must hold:
    - an unchecked argument (type II): the call is on the error's stack;
    - an unchecked result (type I): the call has failed, and the error is in its own statement;
    - the memory the error is about was allocated or freed by the call;
    - the failing line of the same function uses the variable that holds the call's result.
    failed: this call was made to report failure (inject_failure)."""
    pid, site = target["finding"], target.get("site")
    tested = any(c["condition"] for c in (target.get("probe") or {}).get("conditions") or [])
    hit = failed or any(p == pid for p, _ in error["after_hits"])
    if not site or not (hit or (not tested and pid in error["after_reach"])):
        return None
    at_call = [line for line in _lines_in(error["frames"], target["file"])
               if site["call"][0] <= line <= site["call"][1]]
    if at_call and target["type"] == "II":
        return "the error is inside the call"
    if at_call and hit:
        return "the error is in the statement that uses the failed call's result"
    if any(site["call"][0] <= line <= site["call"][1]
           for stack in error["origins"] for line in _lines_in(stack, target["file"])):
        return "the call allocated or freed the memory"
    for line in _lines_in(error["frames"], target["file"]):
        if site["call"][1] < line <= site["function"][1]:
            for name in site["results"]:
                if _uses_result(src / target["file"], line, name, site):
                    return f"line {line} uses `{name}`, the call's result"
    return None


def _lines_in(frames, file):
    """Lines of a file that are on a stack."""
    lines = []
    for _, where in frames:
        m = re.match(r"(.*?):(\d+)(?::\d+)?$", where)
        if m and f"/{m[1]}".endswith("/" + file):
            lines.append(int(m[2]))
    return lines


def _uses_result(path, line, name, site):
    """Does the statement at this line use the variable, with no new value since the call?"""
    root = _parsed(path)
    statement = None
    for node in csyntax.walk(root):
        first, last = csyntax.line(node), node.end_point[0] + 1
        if node.type == "assignment_expression" and site["call"][1] < first < line and \
                csyntax.norm(csyntax.text(node.child_by_field_name("left"))) == name:
            return False
        if csyntax.is_statement(node) and node.type != "compound_statement" and first <= line <= last:
            statement = node  # the innermost one: walk visits parents first
    if statement is None:
        return False
    found = probe.occurrences(statement, name)
    if any(n.type == "compound_statement" for n in csyntax.walk(statement)):
        found = [n for n in found if csyntax.line(n) == line]  # only its head: `if (...) {`
    return bool(found)


def other_errors(replays, credited, out):
    """Sanitizer errors no finding explains: new bugs found on the way, one per place. When one
    came after a finding's condition, that finding is named, but nothing connects the two."""
    groups = {}
    for name, records in replays.items():
        for r in records:
            e = r["error"]
            if not e or (name, r["input"]) in credited:
                continue
            top = e["frames"][0] if e["frames"] else ("?", "?")
            # one group per kind of error and place: "shift exponent -256" and "-10" are one bug
            key = (re.sub(r"-?\b\d+\b", "N", e["kind"]), top[0], re.sub(r":\d+$", "", top[1]))
            g = groups.setdefault(key, {"kind": e["kind"], "where": f"{top[0]} {top[1]}",
                                        "frames": e["frames"][:FRAMES], "harness": name,
                                        "after_findings": set(), "inputs": []})
            g["after_findings"] |= {pid for pid, _ in e["after_hits"]}
            g["inputs"].append(r)
    result = []
    for i, g in enumerate(groups.values(), 1):
        g["count"] = len(g["inputs"])
        g["after_findings"] = sorted(g["after_findings"])
        g["evidence"] = _keep(out, f"other{i}", g.pop("inputs")[:EVIDENCE_PER_FINDING])
        result.append(g)
    return result


def _group(errors):
    """Errors [(harness, record, connection)] as one entry per kind and place."""
    kinds = defaultdict(list)
    for _, r, link in errors:
        top = r["error"]["frames"][0] if r["error"]["frames"] else ("?", "?")
        kinds[(r["error"]["kind"], f"{top[0]} {top[1]}", link)].append(r)
    return [{"kind": k, "where": w, "connection": link, "count": len(rs),
             "frames": rs[0]["error"]["frames"][:FRAMES]} for (k, w, link), rs in kinds.items()]


# ---------------------------------------------------------------- injected failures

def plan_fault(finding, patterns, graph, src):
    """Which failure the finding's call can be told to report. Only for unchecked return values
    (type I): the value is one the fix, or the callee's own code, treats as failure."""
    reason = "only a call whose return value is not checked can be made to report failure"
    for pattern in patterns:
        if pattern["type"] != "I" or pattern["check"]["value"]["kind"] != "return":
            continue
        definition = graph.definition(finding["callee"])
        path = src / definition["file"] if definition else None
        returned = probe.returned_constants(_parsed(path), finding["callee"]) \
            if path and path.is_file() else ()
        value, why = probe.failure_value(pattern["check"], returned)
        if value:
            return {"label": UNDER_FAULT, "value": value, "value_from": why}
        reason = why
    return {"label": UNDER_FAULT, "value": None, "result": "not-injected", "note": reason}


def inject_failure(target, replays, out, src, log_path, jobs):
    """Run inputs that reach the call twice, with the same program and options: as they are (the
    control), and with this one call reporting failure once instead of running. An error only
    counts when the control has none on the same input. This shows what the code does if the call
    fails; it does not show that an input can make it fail."""
    pid, injected = target["finding"], target["injected"]
    name = target.get("harness")
    reaching = [r["input"] for r in replays.get(name, ())
                if pid in r["reach"] and not r["error"] and r["status"] == 0]
    inputs = sorted(reaching, key=lambda i: ((out / i).stat().st_size, i))[:INJECTED_INPUTS]
    if not inputs:
        injected.update(result="not-injected", note="no input runs the call and ends normally")
        return
    control = fuzz.replay(out, name, inputs, log_path, jobs, folder=f"injected/{pid}/control")
    faulty = fuzz.replay(out, name, inputs, log_path, jobs, folder=f"injected/{pid}/fault", fault=pid)
    judge_fault(target, name, control, faulty, src)
    failing = [f for f in faulty if f["error"]]
    injected["evidence"] = _keep(out, f"injected{pid}", failing[:EVIDENCE_PER_FINDING])


def judge_fault(target, name, control, faulty, src):
    injected = target["injected"]
    fired = [(c, f) for c, f in zip(control, faulty, strict=True) if f["fault"]]
    clean = [f for c, f in fired if c["status"] == 0 and not c["error"]]
    errors, separate = [], []
    for f in clean:
        if f["error"]:
            link = connection(f["error"], target, src, failed=True)
            (errors if link else separate).append((name, f, link))
    injected.update(inputs=len(faulty), fired=len(fired), control_failed=len(fired) - len(clean),
                    errors=_group(errors), separate_errors=_group(separate))
    if errors:
        injected["result"] = "error"
        injected["note"] = f"{UNDER_FAULT}: an error connected to the failed call follows"
    elif separate:
        injected["result"] = "separate-error"
        injected["note"] = f"{UNDER_FAULT}: an error follows, but nothing connects it to the failed call"
    elif clean:
        injected["result"] = "no-error"
        injected["note"] = f"{UNDER_FAULT}: no error seen on {len(clean)} inputs"
    else:
        injected["result"] = "inconclusive"
        injected["note"] = f"{UNDER_FAULT}: the call did not fail, or the control failed too"


# ---------------------------------------------------------------- files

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
