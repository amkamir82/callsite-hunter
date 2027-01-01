"""Stage 4, triage: put the static findings (stage 3) and the fuzzing results (stage 5) together,
in the order a person should read them, and write a review page to decide on.

Items:
  findings  call sites from the scan, with what fuzzing showed about them (if verify ran)
  errors    sanitizer errors fuzzing found elsewhere: bugs no pattern predicted

The order comes from rank.py. Each item also gets a suggested next step: `vulnerability` (report
privately for a CVE), `bug` (report as an issue), `ignore`, or `needs-verify`. A call is never
suggested for `ignore` because fuzzing did not trigger it: that shows nothing about its safety.

The decision is a person's: `real`, `guarded`, `harmless` or `unclear`, written into the boxes of
review.md or into triage.json (`decision`, `confidence`, `notes`). Later runs keep it, also when
the scan no longer reports the call.
"""

import hashlib
import json
import logging
import re
from pathlib import Path

from . import csyntax, harness, rank
from . import review as page

log = logging.getLogger(__name__)
EXCERPT_LINES = 4
TOP = 50  # findings that get a full page; the others are listed with their reason
# after this much fuzzing (seconds x instances) of a condition that never happened, reading the
# code tells more than fuzzing longer. It is no evidence that the call is safe.
ENOUGH_FUZZING = 3600
WRITE_ERRORS = ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
                "heap-use-after-free", "double-free", "use-after-poison", "dynamic-stack-buffer-overflow")


def triage(workspace, top=TOP):
    """Triage one project. Returns its items in reading order."""
    path = workspace.triage_dir / "review.md"
    boxes = page.read_boxes(path)
    items, evidence, aside = gather(workspace, boxes)
    _check_boxes(boxes, items, path)
    items = arrange(items)
    _save(workspace, items)
    path.write_text(review(workspace.project.name, items, {workspace.project.name: evidence}, aside, top))
    return items


def triage_projects(workspaces, out, top=TOP):
    """Triage several projects and write one ranking and one review page for all, in out/."""
    path = Path(out) / "review.md"
    boxes = page.read_boxes(path)
    items, evidences, aside = [], {}, []
    for workspace in workspaces:
        found, evidences[workspace.project.name], rules = gather(workspace, boxes)
        items += found
        aside += rules
    _check_boxes(boxes, items, path)
    for workspace in workspaces:  # first save every decision, then replace the pages
        _save(workspace, arrange([i for i in items if i["project"] == workspace.project.name]))
    items = arrange(items)
    path.parent.mkdir(parents=True, exist_ok=True)
    findings = [i["ranked"] for i in items if i["source"] == "scan" and not i.get("gone")]
    (path.parent / "ranking.md").write_text(rank.listing(findings, aside))
    path.write_text(review(", ".join(evidences), items, evidences, aside, top))
    return items


def gather(workspace, boxes):
    """A project's items with the decisions made so far, the evidence for its pages, and the
    rules the scan set aside."""
    scan, src = workspace.scan_dir, workspace.scan_dir / "src"
    findings, aside = rank.load(workspace)
    errors = _load(workspace.verify_dir / "other-errors.json", [])
    cves = cve_details(workspace)
    from .verify import call_graph  # exported once by Joern and cached in 3-scan/
    graph = call_graph(workspace, (scan / "src.commit").read_text().strip())
    exposed = exposed_functions(src, graph)

    items = [finding_item(src, f["finding"], f, f["fuzzing"], cves, exposed) for f in findings]
    items += [error_item(src, error, exposed) for error in errors]
    for item in items:
        item["project"] = workspace.project.name
    previous = {i["id"]: i for i in _load(workspace.triage_dir / "triage.json", [])}
    for (project, item_id), decided in boxes.items():
        if project == workspace.project.name and item_id in previous:
            previous[item_id].update(decided)
    items += [{**old, "project": workspace.project.name} for old in carry_over(items, previous)]
    return items, page.Evidence(workspace, graph, findings), aside


def carry_over(items, previous):
    """Copy a person's decisions to the new items. An item whose line moved is matched by its
    code. Returns the decided items that are not reported any more, marked `gone`."""
    def place(item):
        return item["source"], item["file"], item["function"], item.get("code"), item["title"]

    left = {k: old for k, old in previous.items() if old.get("decision") or old.get("notes")}
    pairs = [(item, left.pop(item["id"], None)) for item in items]
    new_places = [place(item) for item, old in pairs if not old]
    old_places = {}
    for old in left.values():
        old_places.setdefault(place(old), []).append(old)
    for item, old in pairs:
        same = old_places.get(place(item), [])
        if not old and len(same) == 1 and new_places.count(place(item)) == 1:
            old = left.pop(same[0]["id"])
        old = old or {}
        item["decision"], item["notes"] = old.get("decision"), old.get("notes", "")
        item["confidence"] = old.get("confidence")
    return [{**old, "gone": True} for old in left.values()]


def arrange(items):
    """Errors fuzzing saw (facts, not predictions), then findings by rank, then decided items
    the scan no longer reports."""
    findings = [i for i in items if i["source"] == "scan" and not i.get("gone")]
    for item in findings:
        item["ranked"]["decision"] = item["decision"]
        item["ranked"]["item"] = item
    ordered = [f.pop("item") for f in rank.order([i["ranked"] for i in findings])]
    for item in ordered:
        item["reason"], item["score"] = item["ranked"]["reason"], item["ranked"]["score"]
    errors = [i for i in items if i["source"] != "scan" and not i.get("gone")]
    for item in errors:
        item["reason"] = "seen, not predicted: fuzzing stopped on this error"
    errors.sort(key=lambda i: i["decision"] in ("guarded", "harmless", "ignore"))
    return errors + ordered + [i for i in items if i.get("gone")]


def _save(workspace, items):
    workspace.triage_dir.mkdir(parents=True, exist_ok=True)
    kept = [{k: v for k, v in i.items() if k != "ranked"} for i in items]
    (workspace.triage_dir / "triage.json").write_text(json.dumps(kept, indent=1) + "\n")


def _check_boxes(boxes, items, path):
    """Never replace a page while something a person wrote on it has no item to go to."""
    known = {(i["project"], i["id"]) for i in items if i.get("decision") or i.get("notes")}
    lost = [f"{project} {item}" for project, item in boxes if (project, item) not in known]
    if lost:
        raise ValueError(f"{path}: no item for the decision on {', '.join(lost)}; "
                         "move it to triage.json or empty the box")


# ---------------------------------------------------------------- items

def finding_item(src, number, finding, target, cves, exposed):
    item = {
        "id": "F-" + _hash(finding["file"], finding["line"], finding["code"], finding["status"]),
        "source": "scan", "finding": number, "file": finding["file"], "line": finding["line"],
        "function": finding["function"], "code": finding["code"],
        "title": f"{finding['callee']}() call {finding['status'].replace('-', ' ')}",
        "static": {k: finding.get(k) for k in ("type", "verdict", "status", "detail", "arguments", "check",
                                                    "guard_status", "handled_by")
                   if finding.get(k) is not None},
        "cves": [cves.get(c, {"id": c}) for c in finding["cves"]],
        "exposure": _exposure(finding["function"], exposed),
        "excerpt": excerpt(src, finding["file"], finding["line"]),
        "ranked": finding,
    }
    if target and "verdict" in target:
        item["fuzzing"] = {k: target.get(k) for k in (
            "verdict", "reached_by", "hit_by", "inputs", "errors", "evidence", "fuzzed", "probe", "plan")}
    elif target:
        item["fuzzing"] = {"verdict": "no-harness", "note": target.get("note")}
    if finding["type"] == "I":
        item["impact"] = call_impact(src, finding)
    item["suggested"] = suggest_finding(item)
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
                "reason": f"the condition happens ({fz['hit_by']} inputs); "
                          "no memory error seen: check what the value does next"}
    if verdict == "reached-untested" or verdict == "reached" and not (fz.get("probe") or {}).get("condition"):
        return {"decision": "needs-verify",
                "reason": f"the call ran ({fz['reached_by']} inputs), but there was no condition to test, so "
                          "fuzzing says nothing about it: read the code"}
    if verdict == "reached":
        effort = _effort(fz)
        advice = "read the code, longer fuzzing is unlikely to tell more" if effort >= ENOUGH_FUZZING \
            else "fuzz longer or read the code"
        return {"decision": "needs-verify",
                "reason": f"reached by {fz['reached_by']} inputs, the condition not seen in "
                          f"{_duration(effort)} of fuzzing; that does not show the call is safe: {advice}"}
    if verdict == "not-reached":
        return {"decision": "needs-verify",
                "reason": "the fuzzer never ran the call: better seeds or a closer harness"}
    untested = {"no-seeds": "its harness has no real seed inputs, so it was not fuzzed: add seeds",
                "no-probe": "the call could not be instrumented, so it was not tested: read the code"}
    return {"decision": "needs-verify",
            "reason": untested.get(verdict) or fz.get("note") or "no harness reaches it"}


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
        for name in graph.reachable(entry):
            reached.setdefault(name, entry)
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
    lines = page.source_lines(path)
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
    lines = page.source_lines(path)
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


# ---------------------------------------------------------------- the review page

def review(title, items, evidences, aside, top=TOP):
    out = [f"# Triage of {title}", "",
           "PRIVATE: may describe unfixed vulnerabilities. Do not publish or commit.", "",
           f"Read from the top. The first {top} items have a full page below. Fill in the box of each: the",
           "`decision` is real, guarded (name the exact guard), harmless (say why) or unclear (say what is",
           "missing); `confidence` is high, medium or low; `evidence` may take several lines. Run triage",
           "again to save the boxes to triage.json.", "",
           "| # | Item | Where | Why here | Next step | Decision |", "|---|---|---|---|---|---|"]
    present = [i for i in items if not i.get("gone")]
    gone = [i for i in items if i.get("gone")]
    for n, item in enumerate(present, 1):
        out.append(f"| {n} | {_name(item)} | `{item['file']}:{item['line']}` | {item['reason']} | "
                   f"{item['suggested']['decision']} | {item['decision'] or '—'} |")
    out += ["", *rank.aside_table(aside)]
    if gone:
        out += ["", "## Decided earlier, no longer reported by the scan", ""]
        for i in gone:
            out.append(f"- {_name(i)} `{i['file']}:{i['line']}`: {i['decision'] or 'no decision'}; "
                       f"{i.get('notes', '')}")
    for n, item in enumerate(present[:top], 1):
        out += ["", f"## {n}. {_name(item)}", "",
                f"- **Where:** `{item['file']}:{item['line']}` in `{item['function']}()`",
                f"- **Why here:** {item['reason']}"]
        if item["source"] == "scan":
            out += [*_finding_facts(item), "", *evidences[item["project"]].sections(item)]
        else:
            out += [*_error_facts(item), "", *page.fenced(item["excerpt"])]
        out += ["", "**Decision**", "", *page.box(item["project"], item)]
    return "\n".join(out) + "\n"


def _name(item):
    number = f"#{item['finding']}" if item["source"] == "scan" else f" {item['id']}"
    return f"{item.get('project', '')}{number}: {item['title']}"


def _finding_facts(item):
    st, fz, imp = item["static"], item.get("fuzzing"), item.get("impact") or {}
    out = [f"- **Scan:** {st.get('verdict')} / {st.get('status')}: {st.get('detail', '')}"]
    if st.get("guard_status"):
        out.append(f"- **Guard:** {st['guard_status']}")
    if st.get("handled_by"):
        out.append(f"- **Maybe handled by:** {st['handled_by']}")
    for c in item["cves"]:
        cvss = f"CVSS {c['cvss']}" if c.get("cvss") else "no CVSS"
        out.append(f"- **Learned from {c['id']}** ({cvss}; {', '.join(c.get('cwe', []))}): "
                   f"{(c.get('description') or '')[:300]}")
    out.append(_input_fact(item))
    if fz and fz.get("reached_by") is not None:
        condition = (fz.get("probe") or {}).get("condition")
        tested = f"condition `{condition}` hit by {fz['hit_by']}" if condition else "no condition was tested"
        out.append(f"- **Fuzzing:** {fz['verdict']}: reached by {fz['reached_by']} of {fz['inputs']} "
                   f"inputs, {tested} ({_duration(_effort(fz))})")
        for e in fz.get("errors") or []:
            out.append(f"  - {e['kind']} at `{e['where']}` ({e['count']} inputs)")
        if fz.get("evidence"):
            out.append(f"  - inputs: {', '.join(fz['evidence'])} (in 5-verify/)")
    elif fz:
        out.append(f"- **Fuzzing:** {fz.get('note')}")
    if imp.get("unused") or imp.get("used"):
        out.append(f"- **After the call:** used: {', '.join(imp['used']) or 'none'}; "
                   f"never used: {', '.join(imp['unused']) or 'none'}")
    return [*out, f"- **Next step:** {item['suggested']['decision']}: {item['suggested']['reason']}"]


def _error_facts(item):
    e, imp = item["error"], item.get("impact") or {}
    out = [f"- **Fuzzing found:** {e['kind']} ({e['inputs']} inputs, harness `{e['harness']}`)",
           "- **Stack:** " + " ← ".join(f"`{f}`" for f, _ in e["frames"][:5]), _input_fact(item)]
    if imp.get("assigned"):
        out.append(f"- **The value** goes to `{imp['assigned']}`, used on {imp['uses']} other lines "
                   f"of the file: {', '.join(map(str, imp['used_at']))}")
    return [*out, f"- **Inputs:** {', '.join(item['evidence'])} (in 5-verify/)",
            f"- **Next step:** {item['suggested']['decision']}: {item['suggested']['reason']}"]


def _input_fact(item):
    exposure = item.get("exposure") or {}
    if exposure.get("from_input"):
        return f"- **Input:** reachable from `{exposure['entry']}`, which takes untrusted bytes"
    return ("- **Input:** no path from a harness or buffer entry in the call graph. Weak evidence: calls "
            "through pointers are often missing from it")
