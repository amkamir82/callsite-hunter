"""The review page of stage 4: for each finding, what a person needs to judge it without opening
the project, in the order the review-finding skill asks for it: the original fix, the flagged
function, the callee, the callers, how the other call sites do it, and a box for the decision.

A filled-in box is read back into triage.json the next time triage runs, so the page can be
written again without losing anything.
"""

import functools
import json
import re
from pathlib import Path

from . import csyntax, harness

LABELS = ("real", "guarded", "harmless", "unclear")
OLD_DECISIONS = ("vulnerability", "bug", "ignore", "needs-verify")  # still read
WHOLE_FUNCTION = 150  # longer functions are cut to the call's surroundings and related lines
AROUND_CALL = 40
MAX_RELATED = 60
MAX_CALLERS = 8
MAX_RETURNS = 12
MAX_DIFF = 120
MAX_EXAMPLES = 3
MAX_SAME_CALLEE = 12
SOURCES = harness.SOURCE_SUFFIXES | {".h", ".hh", ".hpp", ".hxx"}


# ---------------------------------------------------------------- the decision box

BOX_RE = re.compile(r"^```decision (\S+) (\S+)\n(.*?)^```$", re.M | re.S)
FIELD_RE = re.compile(r"^(decision|confidence|evidence):(.*?)(?=^(?:decision|confidence|evidence):|\Z)",
                      re.M | re.S)


def box(project, item):
    out = []
    if item.get("decision"):
        sure = f" ({item['confidence']} confidence)" if item.get("confidence") else ""
        out = [f"- **Decided:** {item['decision']}{sure}: {item.get('notes') or 'no evidence given'}",
               "- To change it, fill in the box.", ""]
    return [*out, f"```decision {project} {item['id']}", "decision:", "confidence:", "evidence:", "```"]


def read_boxes(path):
    """(project, item id) -> what a person wrote in the boxes of an earlier page."""
    found = {}
    if not path.exists():
        return found
    for project, item, body in BOX_RE.findall(path.read_text()):
        fields = {name: value.strip() for name, value in FIELD_RE.findall(body)}
        if not any(fields.values()):
            continue
        decision = fields.get("decision", "").lower()
        if decision not in ("", *LABELS, *OLD_DECISIONS):
            raise ValueError(f"{path}: {item} has decision '{decision}'; use one of {', '.join(LABELS)}")
        written = {"decision": decision, "confidence": fields.get("confidence"),
                   "notes": fields.get("evidence")}
        found[(project, item)] = {k: v for k, v in written.items() if v}
    return found


# ---------------------------------------------------------------- source

@functools.lru_cache(maxsize=256)
def source_lines(path):
    """A file's lines as compilers count them. Not splitlines(): that also splits at the form
    feeds old C code has between functions, and every later line number is off."""
    return Path(path).read_text(errors="replace").split("\n") if Path(path).is_file() else []


def definition(graph, name, file=None, line=None):
    """The definition of a function: the one around file:line, else the file's own, else one that
    other files can see."""
    defs = graph.functions.get(name, [])
    here = [d for d in defs if d.get("file") == file]
    around = [d for d in here if line and (d.get("line") or 0) <= line <= (d.get("line_end") or 0)]
    visible = [d for d in defs if not d.get("static")]
    return next(iter(around or here or visible or defs), None)


def numbered(lines, numbers, mark=None):
    """These lines with their numbers; gaps become `...`."""
    out, last = [], None
    for n in sorted(numbers):
        if last is not None and n > last + 1:
            out.append("        ...")
        out.append(f"{'>' if n == mark else ' '}{n:6} {lines[n - 1]}")
        last = n
    return "\n".join(out)


def flagged_function(src, graph, finding):
    """The function with the call marked. Of a long one: its head, the lines around the call and
    the lines that mention a name used in the call, since that is where a guard would be."""
    lines, line = source_lines(src / finding["file"]), finding["line"] or 0
    found = definition(graph, finding["function"], finding["file"], line)
    if not lines or not line:
        return ""
    start, end = (found["line"], found["line_end"]) if found and found.get("line_end") else (1, len(lines))
    if not start <= line <= end:
        start, end = 1, len(lines)
    end = min(end, len(lines))
    if end - start < WHOLE_FUNCTION:
        return numbered(lines, range(start, end + 1), line)
    window = set(range(max(start, line - AROUND_CALL), min(end, line + AROUND_CALL) + 1))
    names = set(re.findall(r"\b[A-Za-z_]\w*\b(?!\s*\()", finding["code"])) - {"NULL", "const", "char"}
    related = [n for n in range(start, end + 1) if n not in window
               and names & set(re.findall(r"\b[A-Za-z_]\w*\b", lines[n - 1]))]
    related.sort(key=lambda n: abs(n - line))
    head = range(start, min(end, start + 3) + 1)
    return numbered(lines, window | set(head) | set(related[:MAX_RELATED]), line)


# ---------------------------------------------------------------- callee

def callee_facts(src, graph, name, file):
    """Where the callee is defined, its signature and every way it returns."""
    found = definition(graph, name, file)
    lines = source_lines(src / found["file"]) if found and found.get("file") else []
    if not lines or not found.get("line"):
        macro = _macro(src, name)
        if macro:
            return {"where": macro[0], "signature": macro[1], "returns": [], "macro": True}
        return None
    body = "\n".join(lines[found["line"] - 1:found.get("line_end") or found["line"]])
    signature = re.sub(r"\s+", " ", body.split("{", 1)[0]).strip()
    returns = {}
    for node in csyntax.walk(csyntax.parse(body)):
        if node.type != "return_statement":
            continue
        entry = returns.setdefault((_flat(node), _condition(node)), [])
        entry.append(found["line"] + node.start_point[0])
    return {"where": f"{found['file']}:{found['line']}", "signature": signature, "macro": False,
            "returns": [{"code": code, "when": when, "lines": at} for (code, when), at in returns.items()],
            "definitions": len(graph.functions[name])}


def _condition(node):
    """The nearest `if` around a return, as text."""
    child, parent = node, node.parent
    while parent is not None:
        if parent.type == "if_statement":
            text = _flat(parent.child_by_field_name("condition"))
            return f"not {text}" if parent.child_by_field_name("alternative") == child else text
        child, parent = parent, parent.parent
    return None


def _flat(node):
    return _one_line(csyntax.text(node))


def _one_line(code, limit=160):
    code = re.sub(r"\s+", " ", code).strip()
    return code if len(code) <= limit else code[:limit] + " ..."


@functools.lru_cache(maxsize=512)
def _macro(src, name):
    pattern = re.compile(rf"^[ \t]*#[ \t]*define[ \t]+{re.escape(name)}\b(?:.*\\\n)*.*$", re.M)
    for path in sorted(src.rglob("*")):
        if path.suffix in SOURCES and path.is_file():
            text = path.read_text(errors="replace")
            if name in text and (m := pattern.search(text)):
                return f"{path.relative_to(src)}:{text.count(chr(10), 0, m.start()) + 1}", m.group(0).strip()
    return None


# ---------------------------------------------------------------- callers and other call sites

def callers(src, graph, finding):
    """Functions that call the flagged one, with the calling lines; or that take its address."""
    name = finding["function"]
    target = definition(graph, name, finding["file"], finding["line"])
    mention = re.compile(rf"\b{re.escape(name)}\b")
    found = []
    for defs in graph.functions.values():
        for d in defs:
            if d["name"] == name or target and target.get("static") and d.get("file") != target.get("file"):
                continue
            called, registered = name in d["calls"], name in d.get("refs", [])
            if not called and not registered:
                continue
            lines = source_lines(src / d["file"]) if d.get("file") else []
            span = range(d.get("line") or 1, min(d.get("line_end") or 0, len(lines)) + 1)
            used = [(n, lines[n - 1].strip()) for n in span if mention.search(lines[n - 1])]
            if not used and not called:
                continue  # the graph credits a file's global references to all its functions
            found.append({"function": d["name"], "file": d.get("file"), "lines": used[:3],
                          "how": "calls it" if called else "takes its address"})
    return sorted(found, key=lambda c: (c["file"] != finding["file"], c["file"] or "", c["function"]))


def other_sites(sites, finding):
    """Calls that follow the finding's rule, nearest first: same function, same file, elsewhere.
    One example per function; and how many calls got each verdict."""
    same = [s for s in sites if s["pattern"] == finding["patterns"][0]]
    counts = {}
    for s in same:
        counts[s["verdict"]] = counts.get(s["verdict"], 0) + 1
    good = [s for s in same if s["verdict"] == "ok" and s["line"]]
    here, line = (finding["file"], finding["function"]), finding["line"] or 0
    good.sort(key=lambda s: ((s["file"], s["function"]) != here, s["file"] != here[0], s["file"],
                             abs(s["line"] - line)))
    examples, seen = [], set()
    for s in good:
        if (s["file"], s["function"]) not in seen:
            seen.add((s["file"], s["function"]))
            examples.append(s)
    return counts, examples[:MAX_EXAMPLES]


def site_excerpt(src, site, before=2, after=5):
    """The call and the check that covers it."""
    lines, line = source_lines(src / site["file"]), site["line"]
    if not 0 < line <= len(lines):
        return ""
    wanted = set(range(max(1, line - before), min(len(lines), line + after) + 1))
    guards = [a["guard"] for a in site.get("arguments", []) if a.get("guard")]
    for check in [*guards, site.get("check") or {}]:
        at = check.get("line")
        if at and 0 < at <= len(lines):
            wanted |= {at, min(len(lines), at + 1)}
    return numbered(lines, wanted, line)


# ---------------------------------------------------------------- the original fix

def rule_text(pattern):
    """What was learned, in words, so that a reader can compare it with the diff."""
    check, guard = pattern.get("check"), pattern.get("guard")
    if check:
        value = "an output argument" if check["value"]["kind"] != "return" else "the returned value"
        condition = _one_line(check["condition"])
        return f"{value} of `{pattern['callee']}()` must be checked; the fix wrote `{condition}`"
    condition = _one_line((guard or {}).get("condition") or "")
    return f"arguments of `{pattern['callee']}()` must be checked before the call" + \
        (f"; the fix wrote `{condition}`" if condition else "")


def original_fix(workspace, pattern):
    """The fix as a diff. When it is long, only the hunks that add the learned condition."""
    path = workspace.collect_dir / "analyzer" / "final" / pattern["cve"] / "patch.diff"
    if not path.exists():
        return "", None
    diff = path.read_text(errors="replace")
    hunks = [h for h in re.split(r"^(?=@@ )", diff, flags=re.M) if h.strip()]
    note = None
    if diff.count("\n") > MAX_DIFF:
        condition = (pattern.get("check") or pattern.get("guard") or {}).get("condition") or ""
        added = ["".join(csyntax.norm(x[1:]) for x in h.splitlines() if x.startswith("+")) for h in hunks]
        wanted = csyntax.norm(condition)
        kept = [h for h, a in zip(hunks, added, strict=True) if wanted and wanted in a] or hunks
        text = "".join(kept).splitlines()
        note = f"shortened: {len(kept)} of {len(hunks)} hunks, at most {MAX_DIFF} lines; whole diff in {path}"
        diff = "\n".join(text[:MAX_DIFF])
    return diff.rstrip(), note


# ---------------------------------------------------------------- the page

def fenced(text, language="c"):
    """A code block whose fence no line of the code can close."""
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    return [f"{fence}{language}", text, fence]


class Evidence:
    """What the pages of one project's findings are written from."""

    def __init__(self, workspace, graph, findings):
        self.workspace, self.graph = workspace, graph
        self.src = workspace.scan_dir / "src"
        self.findings = {f["finding"]: f for f in findings}
        self.sites = json.loads((workspace.scan_dir / "sites.json").read_text())
        patterns = workspace.select_dir / "patterns.json"
        self.patterns = {p["id"]: p for p in json.loads(patterns.read_text())} if patterns.exists() else {}

    def sections(self, item):
        finding = self.findings[item["finding"]]
        return [*self._fix(finding), "", "**The flagged function**", "",
                *fenced(flagged_function(self.src, self.graph, finding)), "",
                *self._callee(finding), "", *self._callers(finding), "", *self._others(finding)]

    def _fix(self, finding):
        out, shown = ["**The original fix**", ""], set()
        for pid in finding["patterns"]:
            pattern = self.patterns.get(pid)
            if pattern is None:
                continue
            out.append(f"- Rule {pid}: {rule_text(pattern)}")
            diff, note = original_fix(self.workspace, pattern)
            if pattern["cve"] in shown or not diff:
                continue
            shown.add(pattern["cve"])
            out += ["", *([f"({note})"] if note else []), *fenced(diff, "diff"), ""]
        return out

    def _callee(self, finding):
        name = finding["callee"]
        facts = callee_facts(self.src, self.graph, name, finding["file"])
        if facts is None:
            return [f"**The callee:** `{name}()` is not defined in this project; see its manual."]
        out = [f"**The callee**, `{facts['where']}`", "", *fenced(facts["signature"])]
        if facts["macro"]:
            return [*out, "", "It is a macro."]
        if facts["definitions"] > 1:
            out += ["", f"{facts['definitions']} definitions have this name; check that this is the one."]
        out += ["", "It returns:" if facts["returns"] else "It has no return statement."]
        for r in facts["returns"][:MAX_RETURNS]:
            when = f", inside `if {r['when']}`" if r["when"] else ""
            out.append(f"- `{r['code']}`{when} (line {', '.join(map(str, r['lines'][:4]))})")
        if len(facts["returns"]) > MAX_RETURNS:
            out.append(f"- and {len(facts['returns']) - MAX_RETURNS} other ways")
        return out

    def _callers(self, finding):
        found = callers(self.src, self.graph, finding)
        if not found:
            return [f"**Callers:** none found for `{finding['function']}()`. It may be public API, or be "
                    "called through a pointer."]
        out = [f"**Callers of `{finding['function']}()`** ({len(found)}, matched by name)", ""]
        for c in found[:MAX_CALLERS]:
            lines = "; ".join(f"line {n}: `` {code} ``" for n, code in c["lines"])
            out.append(f"- `{c['function']}` in `{c['file']}` {c['how']}{': ' + lines if lines else ''}")
        if len(found) > MAX_CALLERS:
            out.append(f"- and {len(found) - MAX_CALLERS} more")
        return out

    def _others(self, finding):
        counts, examples = other_sites(self.sites, finding)
        out = [f"**Other calls of `{finding['callee']}()`** under rule {finding['patterns'][0]}: "
               + ", ".join(f"{counts.get(v, 0)} {v}" for v in ("ok", "finding", "weak", "skip")), ""]
        if not examples:
            out.append("No call follows this rule, so there is nothing to compare with.")
        for s in examples:
            out += [f"`{s['file']}:{s['line']}` in `{s['function']}`", *fenced(site_excerpt(self.src, s)), ""]
        same = [f for f in self.findings.values() if f["callee"] == finding["callee"] and f is not finding]
        if same:
            same.sort(key=lambda f: f["rank"])
            named = [f"#{f['finding']} `{f['file']}:{f['line']}`" for f in same[:MAX_SAME_CALLEE]]
            more = f" and {len(same) - len(named)} more" if len(same) > len(named) else ""
            out.append(f"Findings for the same callee: {', '.join(named)}{more}")
        return out
