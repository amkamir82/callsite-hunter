"""Stage 4, triage: put the static findings (stage 3) and the fuzzing results (stage 5) together,
suggest a decision for each and write a review for a person to confirm.

Items:
  findings  call sites from the scan, with what fuzzing showed about them (if verify ran)
  errors    sanitizer errors fuzzing found elsewhere: bugs no pattern predicted

Suggested decisions, as in the pipeline: `vulnerability` (report privately for a CVE), `bug`
(report as an issue), `ignore`, or `needs-verify` (fuzz it, or write its harness, first).
A decision written into triage.json by hand is kept when triage runs again.
"""

import hashlib
import json
import re
from pathlib import Path

from . import csyntax, harness

EXCERPT_LINES = 4
# a "never hit" counts as evidence only after this much fuzzing (seconds x instances)
ENOUGH_FUZZING = 3600
WRITE_ERRORS = ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
                "heap-use-after-free", "double-free", "use-after-poison", "dynamic-stack-buffer-overflow")
RANK = {"vulnerability": 0, "bug": 1, "needs-verify": 2, "ignore": 3}


def triage(workspace):
    scan, out = workspace.scan_dir, workspace.triage_dir
    src = scan / "src"
    findings = json.loads((scan / "findings.json").read_text())
    verify_dir = workspace.verify_dir
    targets = _load(verify_dir / "targets.json", [])
    errors = _load(verify_dir / "other-errors.json", [])
    cves = cve_details(workspace)
    from .verify import call_graph  # exported once by Joern and cached in 3-scan/
    graph = call_graph(workspace, (scan / "src.commit").read_text().strip())
    exposed = exposed_functions(src, graph)

    by_number = {t["finding"]: t for t in targets}
    items = []
    for number, finding in enumerate(findings, 1):
        items.append(finding_item(src, number, finding, by_number.get(number), cves, exposed))
    for error in errors:
        items.append(error_item(src, error, exposed))

    out.mkdir(parents=True, exist_ok=True)
    previous = {i["id"]: i for i in _load(out / "triage.json", [])}
    for item in items:
        old = previous.get(item["id"], {})
        item["decision"] = old.get("decision")
        item["notes"] = old.get("notes", "")
    items.sort(key=lambda i: (RANK[i["decision"] or i["suggested"]["decision"]], -i["score"]))
    (out / "triage.json").write_text(json.dumps(items, indent=1) + "\n")
    (out / "review.md").write_text(review(workspace, items))
    return items


# ---------------------------------------------------------------- items

def finding_item(src, number, finding, target, cves, exposed):
    item = {
        "id": "F-" + _hash(finding["file"], finding["line"], finding["code"], finding["status"]),
        "source": "scan", "finding": number, "file": finding["file"], "line": finding["line"],
        "function": finding["function"], "code": finding["code"],
        "title": f"{finding['callee']}() call {finding['status'].replace('-', ' ')}",
        "static": {k: finding.get(k) for k in ("type", "verdict", "status", "detail", "arguments", "check")
                   if finding.get(k) is not None},
        "cves": [cves.get(c, {"id": c}) for c in finding["cves"]],
        "exposure": _exposure(finding["function"], exposed),
        "excerpt": excerpt(src, finding["file"], finding["line"]),
    }
    if target and "verdict" in target:
        item["fuzzing"] = {k: target.get(k) for k in (
            "verdict", "reached_by", "hit_by", "inputs", "errors", "evidence", "fuzzed", "probe", "plan")}
    elif target:
        item["fuzzing"] = {"verdict": "no-harness", "note": target.get("note")}
    if finding["type"] == "I":
        item["impact"] = call_impact(src, finding)
    item["suggested"] = suggest_finding(item)
    item["score"] = _score(item)
    return item


def error_item(src, error, exposed):
    file, line = _location(error["where"])
    function = error["frames"][0][0] if error["frames"] else "?"
    kind = re.sub(r"-?\b\d+\b", "N", error["kind"])
    item = {
        "id": "E-" + _hash(kind, file, function),
        "source": "fuzzing", "file": file, "line": line, "function": function,
        "title": error["kind"],
        "error": {"kind": error["kind"], "frames": error["frames"], "inputs": error["count"],
                  "harness": error["harness"]},
        "evidence": error["evidence"],
        "exposure": _exposure(function, exposed),
        "excerpt": excerpt(src, file, line) if file else "",
        "impact": value_uses(src, file, line) if file else {},
    }
    item["suggested"] = suggest_error(item)
    item["score"] = _score(item)
    return item


# ---------------------------------------------------------------- suggestions

def suggest_finding(item):
    fz = item.get("fuzzing")
    if not fz:
        return {"decision": "needs-verify", "reason": "not fuzzed yet: run `verify`"}
    verdict = fz["verdict"]
    if verdict == "memory-error":
        kinds = [e["kind"] for e in fz.get("errors", [])]
        if any(k.startswith("AddressSanitizer") for k in kinds):
            return {"decision": "vulnerability",
                    "reason": f"a memory error follows the condition: {', '.join(kinds)}"}
        return {"decision": "bug", "reason": f"undefined behaviour follows the condition: {', '.join(kinds)}"}
    if verdict == "condition-hit":
        impact = item.get("impact") or {}
        if impact.get("unused"):
            return {"decision": "ignore",
                    "reason": f"the condition happens ({fz['hit_by']} inputs), but "
                              f"what it fills ({', '.join(impact['unused'])}) is never used after the call"}
        return {"decision": "bug",
                "reason": f"the condition happens ({fz['hit_by']} inputs) and the code goes on; "
                          "no memory error seen: check what the value does next"}
    if verdict == "reached":
        effort = _effort(fz)
        if effort >= ENOUGH_FUZZING:
            return {"decision": "ignore",
                    "reason": f"reached by {fz['reached_by']} inputs in {_duration(effort)} of fuzzing; "
                              "the condition never happened"}
        return {"decision": "needs-verify",
                "reason": f"reached, the condition never happened, but after only {_duration(effort)} "
                          "of fuzzing: run longer"}
    if verdict == "not-reached":
        return {"decision": "needs-verify",
                "reason": "the fuzzer never ran the call: better seeds or a closer harness"}
    return {"decision": "needs-verify", "reason": fz.get("note") or "no harness reaches it"}


def suggest_error(item):
    kind = item["error"]["kind"]
    if kind.startswith("AddressSanitizer"):
        if any(w in kind for w in WRITE_ERRORS):
            return {"decision": "vulnerability", "reason": f"memory corruption: {kind}"}
        return {"decision": "vulnerability", "reason": f"memory safety error, check impact: {kind}"}
    if kind.startswith(("MemorySanitizer", "LeakSanitizer")):
        return {"decision": "bug", "reason": kind}
    return {"decision": "bug", "reason": f"undefined behaviour from input; check whether the value "
                                         f"reaches a size or an index: {kind}"}


def _score(item):
    """Higher first within a decision: exposure to input, how bad the original CVEs were, how
    often fuzzing saw it."""
    score = 0.0
    if item.get("exposure", {}).get("from_input"):
        score += 5
    score += max([c.get("cvss") or 0 for c in item.get("cves", [])], default=0)
    fz = item.get("fuzzing") or {}
    score += min(5, (fz.get("hit_by") or 0) + (item.get("error", {}).get("inputs") or 0)) / 5
    return round(score, 2)


# ---------------------------------------------------------------- evidence helpers

def cve_details(workspace):
    """CVE id -> description, CVSS score and CWE, from stage 1's NVD cache."""
    details = {}
    for path in sorted((workspace.collect_dir / "cache").rglob("nvd-*.json")):
        for cve in _load(path, []):
            metrics = cve.get("metrics", {})
            score, severity = None, None
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    m = metrics[key][0]
                    score = m["cvssData"].get("baseScore")
                    severity = m["cvssData"].get("baseSeverity") or m.get("baseSeverity")
                    break
            cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])})
            text = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
            details[cve["id"]] = {"id": cve["id"], "cvss": score, "severity": severity, "cwe": cwes,
                                  "description": text}
    return details


def exposed_functions(src, graph):
    """Functions reachable from where untrusted bytes enter: the project's fuzz harnesses and
    public functions that take a buffer. name -> one entry that reaches it."""
    entries = set()
    for _, calls in harness.existing_harnesses(src):
        entries |= set(calls)
    for name, defs in graph.functions.items():
        d = defs[0]
        names = harness.parameter_names(src, d)
        if harness.is_entry(src, d) and harness.buffer_call(d.get("signature", ""), names):
            entries.add(name)
    reached = {}
    for entry in sorted(entries):
        stack = [entry]
        while stack:
            name = stack.pop()
            if name in reached:
                continue
            reached[name] = entry
            stack.extend(graph.calls(name) + graph.callbacks(name))
    return reached


def _exposure(function, exposed):
    if exposed is None:
        return {}
    if function in exposed:
        return {"from_input": True, "entry": exposed[function]}
    return {"from_input": False}


def call_impact(src, finding):
    """For a call whose result may be wrong: do the buffers it fills get used afterwards?"""
    path = src / finding["file"]
    if not path.is_file():
        return {}
    root = csyntax.parse(path.read_text(errors="replace"))
    function = _function_at(root, finding["line"])
    if function is None:
        return {}
    call = next((c for c in csyntax.calls(function) if csyntax.line(c) == finding["line"]
                 and csyntax.callee(c) == finding["callee"]), None)
    if call is None:
        return {}
    body = function.text.decode(errors="replace")
    before = body[:call.start_byte - function.start_byte]
    rest = body[call.end_byte - function.start_byte:]
    # what the call fills: identifiers it gets that the function hasn't used before, except to
    # declare them (`char buf[24];`); the others (a stream, a size) are inputs
    filled = []
    for a in csyntax.argument_nodes(call):
        name = csyntax.text(a)
        if a.type == "identifier":
            uses = re.findall(rf"[^;{{}}]*\b{re.escape(name)}\b[^;{{}}]*;?", before)
            if all(re.match(rf"\s*[\w\s*]+\b{re.escape(name)}\s*(\[[^\]]*\])?\s*;", u) for u in uses):
                filled.append(name)
    unused = [n for n in filled if not re.search(rf"\b{re.escape(n)}\b", rest)]
    return {"unused": unused, "used": [n for n in filled if n not in unused]}


def value_uses(src, file, line, limit=8):
    """For an error inside an assignment: where else the assigned value is used in the file."""
    path = src / file
    if not path.is_file():
        return {}
    lines = path.read_text(errors="replace").splitlines()
    if not 0 < line <= len(lines):
        return {}
    m = re.match(r"\s*([\w>.\-\[\]]+?)\s*[-+*/|&^]?=[^=]", lines[line - 1])
    if not m:
        return {}
    target = m.group(1)
    if "->" in target or "." in target:  # a field: wherever the file touches it
        field = target.rsplit("->", 1)[-1].rsplit(".", 1)[-1]
        pattern, scope = rf"(->|\.){re.escape(field)}\b", range(1, len(lines) + 1)
    else:  # a local: within its function
        function = _function_at(csyntax.parse("\n".join(lines)), line)
        pattern = rf"\b{re.escape(target)}\b"
        scope = range(csyntax.line(function), function.end_point[0] + 2) if function else [line]
    uses = [i for i in scope if i != line and re.search(pattern, lines[i - 1])]
    return {"assigned": target, "used_at": uses[:limit], "uses": len(uses)}


def excerpt(src, file, line, around=EXCERPT_LINES):
    path = src / file
    if not path.is_file() or not line:
        return ""
    lines = path.read_text(errors="replace").splitlines()
    start, end = max(1, line - around), min(len(lines), line + around)
    return "\n".join(f"{'>' if i == line else ' '}{i:5} {lines[i - 1]}" for i in range(start, end + 1))


def _function_at(root, line):
    for node in csyntax.walk(root):
        if node.type == "function_definition" and csyntax.line(node) <= line <= node.end_point[0] + 1:
            return node
    return None


def _location(where):
    """'parse_chunk /work/src/lib/decoder.c:812:5' -> ('lib/decoder.c', 812)."""
    m = re.search(r"(?:/work/src/)?([^\s:]+):(\d+)", where.split(" ", 1)[-1])
    if not m:
        return None, None
    return m.group(1), int(m.group(2))


def _effort(fz):
    f = fz.get("fuzzed") or {}
    return (f.get("seconds") or 0) * (f.get("jobs") or 1)


def _duration(seconds):
    if not seconds:
        return "an unrecorded time"
    return f"{seconds / 3600:.1f} CPU-hours" if seconds >= 3600 else f"{seconds // 60} CPU-minutes"


def _hash(*parts):
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:8]


def _load(path, default):
    return json.loads(Path(path).read_text()) if Path(path).exists() else default


# ---------------------------------------------------------------- the review

def review(workspace, items):
    out = [f"# Triage of {workspace.project}", "",
           "PRIVATE: may describe unfixed vulnerabilities. Do not publish or commit.", "",
           "Edit `decision` (vulnerability / bug / ignore / needs-verify) and `notes` in "
           "triage.json; they are kept when triage runs again.", "",
           "| # | Item | Where | Suggested | Decision |", "|---|---|---|---|---|"]
    for i, item in enumerate(items, 1):
        out.append(f"| {i} | {item['title']} | `{item['file']}:{item['line']}` | "
                   f"{item['suggested']['decision']} | {item['decision'] or '—'} |")
    for i, item in enumerate(items, 1):
        out += ["", f"## {i}. {item['title']} ({item['id']})", "",
                f"- **Where:** `{item['file']}:{item['line']}` in `{item['function']}()`"]
        exposure = item.get("exposure") or {}
        if exposure.get("from_input"):
            out.append(f"- **Input:** reachable from `{exposure['entry']}`, which takes untrusted bytes")
        elif exposure:
            out.append("- **Input:** not reachable from a buffer entry or harness (by the call graph)")
        if item["source"] == "scan":
            st = item["static"]
            out.append(f"- **Scan:** {st.get('verdict')} / {st.get('status')}: {st.get('detail', '')}")
            for c in item["cves"]:
                cvss = f"CVSS {c['cvss']}" if c.get("cvss") else "no CVSS"
                out.append(f"- **Learned from {c['id']}** ({cvss}; {', '.join(c.get('cwe', []))}): "
                           f"{(c.get('description') or '')[:300]}")
            fz = item.get("fuzzing")
            if fz and fz.get("reached_by") is not None:
                out.append(f"- **Fuzzing:** {fz['verdict']}: reached by {fz['reached_by']} of {fz['inputs']} "
                           f"inputs, condition hit by {fz['hit_by']} ({_duration(_effort(fz))}); probe: "
                           f"`{(fz.get('probe') or {}).get('condition')}`")
                for e in fz.get("errors") or []:
                    out.append(f"  - {e['kind']} at `{e['where']}` ({e['count']} inputs)")
                if fz.get("evidence"):
                    out.append(f"  - inputs: {', '.join(fz['evidence'])} (in 5-verify/)")
            elif fz:
                out.append(f"- **Fuzzing:** {fz.get('note')}")
            imp = item.get("impact") or {}
            if imp.get("unused") or imp.get("used"):
                out.append(f"- **After the call:** used: {', '.join(imp['used']) or 'none'}; "
                           f"never used: {', '.join(imp['unused']) or 'none'}")
        else:
            e = item["error"]
            out.append(f"- **Fuzzing found:** {e['kind']} ({e['inputs']} inputs, harness `{e['harness']}`)")
            out.append("- **Stack:** " + " ← ".join(f"`{f}`" for f, _ in e["frames"][:5]))
            imp = item.get("impact") or {}
            if imp.get("assigned"):
                out.append(f"- **The value** goes to `{imp['assigned']}`, used on {imp['uses']} other lines "
                           f"of the file: {', '.join(map(str, imp['used_at']))}")
            out.append(f"- **Inputs:** {', '.join(item['evidence'])} (in 5-verify/)")
        out += [f"- **Suggested:** {item['suggested']['decision']}: {item['suggested']['reason']}", "",
                "```c", item["excerpt"], "```"]
    return "\n".join(out) + "\n"
