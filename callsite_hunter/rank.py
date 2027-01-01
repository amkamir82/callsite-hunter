"""Put findings in the order a person should read them, with a one-line reason for each.

Bugs are deviant behaviour (Engler et al., SOSP 2001): a call that skips a check nearly every
other caller makes deserves a look first. The score is the share of a callee's judged calls that
follow the rule, counted carefully: the lower end of its 95% Wilson interval, so that 3 of 3 is
weaker evidence than 90 of 100. (ESSS uses the same bound to keep rare functions reportable; here
it is strict, and lowers them.)

Findings of one callee stand or fall together, so they are grouped: callees come in order of
their best score and get SHOWN_PER_CALLEE places per round. Calls without any check come before
calls whose check may not be enough. Nothing is ever left out.

Reachability, fuzzing hits and the old CVE's severity don't change the order: none of them told
real findings from false ones in the findings labelled so far. They are shown as evidence.
"""

import json
import re
from collections import Counter, defaultdict

from . import bench
from .harm import HIGH, LOW, MEDIUM, Harm

CONFIDENCE_Z = 1.96  # 95%
SHOWN_PER_CALLEE = 5  # the first 50 places are shared by at least ten callees

# What moves a finding out of the normal order, best first
SEEN, HARMFUL, UNCHECKED, DOUBTFUL, HARMLESS, BROKEN_RULE, DISMISSED = range(7)
DECIDED = {"real": SEEN, "vulnerability": SEEN, "bug": SEEN,
           "guarded": DISMISSED, "harmless": DISMISSED, "ignore": DISMISSED}

SIDE_FOLDERS = {"test": "test", "tests": "test", "testing": "test", "testsuite": "test",
                "example": "example", "examples": "example", "sample": "example", "samples": "example",
                "demo": "example", "demos": "example", "doc": "documentation", "docs": "documentation",
                "www": "documentation"}
CLEANUP_WORDS = {"free", "destroy", "cleanup", "close", "release", "relinquish", "dispose", "teardown",
                 "finalize", "terminus"}


def wilson_lower(follow, judged, z=CONFIDENCE_Z):
    """Lower end of the Wilson score interval of follow/judged; 0 when nothing was judged."""
    if not judged:
        return 0.0
    share, zz = follow / judged, z * z / judged
    margin = z * ((share * (1 - share) + zz / 4) / judged) ** 0.5
    return max(0.0, (share + zz / 2 - margin) / (1 + zz))


# ---------------------------------------------------------------- input

def load(workspace):
    """A project's findings with what ranking needs, and its set-aside rules."""
    scan = workspace.scan_dir
    findings = json.loads((scan / "findings.json").read_text())
    sites = json.loads((scan / "sites.json").read_text())
    counts = count_sites(sites)
    targets = fuzzing_results(findings, _load(workspace.verify_dir / "targets.json", []))
    failed = failed_rules(_load(workspace.dir / "bench" / "gate.json", []),
                          _load(workspace.select_dir / "patterns.json", []))
    harm = Harm(scan / "src")
    for number, finding in enumerate(findings, 1):
        finding["harm"], finding["harm_reason"] = harm.of(finding)
        finding.update(project=workspace.project.name, finding=number, fuzzing=targets.get(number))
        finding["error_seen"] = (finding["fuzzing"] or {}).get("verdict") == "memory-error"
        measure(finding, counts, failed)
    return findings, set_aside(sites, workspace.project.name)


def fuzzing_results(findings, targets):
    """Finding number -> its result from stage 5. Matched by the call itself: numbers change when
    the scan runs again, and a result must not go to another finding."""
    def call(row):
        return row["file"], row["line"], row["code"]

    by_call = {call(t): t for t in targets}
    return {n: by_call[call(f)] for n, f in enumerate(findings, 1) if call(f) in by_call}


def failed_rules(gate, patterns):
    """Rules that missed the very bug they were learned from (rows of the benchmark's gate.json).
    Not held back: rules it could not test, rules that changed since, and rules that still report
    a call after the fix, since the fix itself may be incomplete."""
    current = {p["id"]: bench.rule_hash(p) for p in patterns}
    return {row["rule"] for row in gate if row["outcome"] == "fail"
            and current.get(row["rule"]) == row["rule_hash"]
            and not row["reason"].startswith("still flagged after")}


def count_sites(sites):
    """Pattern id -> how many of the callee's calls are ok, doubtful (a check is there but may
    not be enough) or unchecked. Calls the rule doesn't apply to (`skip`) are not judged."""
    counts = defaultdict(Counter)
    for site in sites:
        if site["verdict"] == "ok":
            counts[site["pattern"]]["ok"] += 1
        elif site["verdict"] in ("finding", "weak"):
            counts[site["pattern"]]["doubtful" if doubtful(site) else "unchecked"] += 1
    return counts


def doubtful(site):
    return site["verdict"] == "weak" or site.get("guard_status") in ("present", "unknown")


def set_aside(sites, project):
    """Rules most call sites break: the scan reports no findings for them. Listed, so that a
    person knows what is not in the ranking."""
    rules = Counter((s["pattern"], s["callee"]) for s in sites if s["status"] == "not-a-rule")
    counts = count_sites(sites)
    return [{"project": project, "pattern": p, "callee": callee, "ok": counts[p]["ok"], "broken": n}
            for (p, callee), n in rules.most_common()]


# ---------------------------------------------------------------- score

def measure(finding, counts, failed=()):
    """Add the finding's score: its strongest rule among those that pass their own fix. An
    unchecked call is compared with calls that check at all, a doubtful one with sound checks."""
    # a rule carried over to a similar function (`CVE-1#1~name`) is as good as its original
    rules = [p for p in finding["patterns"] if p.split("~")[0] not in failed]
    best = (0.0, 0, 0)
    for pattern in rules or finding["patterns"]:
        c = counts[pattern]
        follow = c["ok"] + (0 if doubtful(finding) else c["doubtful"])
        judged = c["ok"] + c["doubtful"] + c["unchecked"]
        best = max(best, (wilson_lower(follow, judged), follow, judged))
    finding["score"], finding["follow"], finding["judged"] = round(best[0], 3), best[1], best[2]
    finding["rule_failed"] = not rules
    finding["context"] = context(finding["file"], finding["function"])


def context(file, function):
    """`test`, `example`, `documentation` or `cleanup` code, else None."""
    for folder in file.lower().split("/")[:-1]:
        if folder in SIDE_FOLDERS:
            return SIDE_FOLDERS[folder]
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", function)
    return "cleanup" if any(w.lower() in CLEANUP_WORDS for w in words) else None


# ---------------------------------------------------------------- order

def order(findings):
    """All findings in reading order, each with its place in its group and a reason. A
    `decision` made by a person moves a finding to the front or the end."""
    groups = defaultdict(list)
    for finding in findings:
        groups[(finding["project"], finding["callee"])].append(finding)
    result = []
    for tier in range(DISMISSED + 1):
        result += _rounds([[f for f in group if _tier(f) == tier] for group in groups.values()])
    placed = Counter()
    for rank, finding in enumerate(result, 1):
        key = (finding["project"], finding["callee"])
        placed[key] += 1
        finding.update(rank=rank, group_size=len(groups[key]), group_place=placed[key])
        finding["reason"] = reason(finding)
    return result


def _tier(finding):
    if finding.get("decision") in DECIDED:
        return DECIDED[finding["decision"]]
    if finding.get("error_seen"):
        return SEEN
    if finding.get("rule_failed"):
        return BROKEN_RULE
    harm = finding.get("harm", MEDIUM)
    if harm == LOW:
        return HARMLESS
    if doubtful(finding):
        return DOUBTFUL
    return HARMFUL if harm == HIGH else UNCHECKED


def _rounds(groups):
    """Best group first, SHOWN_PER_CALLEE findings of each; then the next ones of each; ..."""
    groups = sorted((sorted(g, key=_within_group) for g in groups if g),
                    key=lambda g: (-g[0]["score"], g[0]["project"], g[0]["callee"]))
    result, start = [], 0
    while any(len(g) > start for g in groups):
        for group in groups:
            result += group[start:start + SHOWN_PER_CALLEE]
        start += SHOWN_PER_CALLEE
    return result


def _within_group(finding):
    """The representative: highest score, no check seen, shipped code; then by place in the code."""
    return (-finding["score"], doubtful(finding), finding["context"] is not None,
            finding["file"], finding["line"] or 0)


def reason(finding):
    """One line: why the finding is where it is."""
    follow, judged = finding["follow"], finding["judged"]
    if not follow:
        text = f"no comparison: none of the {judged} judged calls of {finding['callee']}() follows this rule"
    else:
        strength = "stands out" if finding["score"] >= 0.75 else \
            "somewhat unusual" if finding["score"] >= 0.5 else "weak sign"
        text = (f"{strength}: {follow} of {judged} judged calls of {finding['callee']}() follow this rule "
                f"(at least {finding['score']:.0%}, allowing for chance)")
    decision = finding.get("decision")
    if decision in DECIDED:
        text = f"decided: {decision}; {text}"
    elif finding.get("error_seen"):
        text = f"fuzzing saw a sanitizer error here; {text}"
    elif finding.get("rule_failed"):
        text = f"held back: the rule fails on its own fix; {text}"
    if doubtful(finding):
        text += "; a check is there but may not be enough"
    if finding.get("similar_to"):
        text += f"; rule carried over from {finding['similar_to']['callee']}()"
    if finding.get("harm_reason"):
        text += f"; {finding['harm_reason']}"
    if finding.get("built_if"):
        text += f"; only built under `{' / '.join(finding['built_if'])}`"
    if finding["context"]:
        text += f"; {finding['context']} code"
    if finding["group_size"] > 1:
        text += f"; {finding['group_place']} of {finding['group_size']} findings for this callee"
    return text


# ---------------------------------------------------------------- output

def rank_projects(workspaces):
    """Findings of several projects in one order, and the rules set aside."""
    findings, aside = [], []
    for workspace in workspaces:
        found, rules = load(workspace)
        findings += found
        aside += rules
    return order(findings), aside


def listing(findings, aside):
    """The ranking as Markdown: one line per callee, then every finding, then what was set aside."""
    out = ["# Ranking", "", "PRIVATE: may describe unfixed vulnerabilities. Do not publish or commit.", "",
           "## By callee", "", "| First rank | Project | Callee | Findings | Best example | Why |",
           "|---|---|---|---|---|---|"]
    for f in findings:
        if f["group_place"] == 1:
            out.append(f"| {f['rank']} | {f['project']} | `{f['callee']}` | {f['group_size']} | "
                       f"#{f['finding']} `{f['file']}:{f['line']}` | {f['reason']} |")
    out += ["", "## Every finding, in reading order", "",
            "| Rank | Finding | Where | Why |", "|---|---|---|---|"]
    for f in findings:
        out.append(f"| {f['rank']} | {f['project']}#{f['finding']} | `{f['file']}:{f['line']}` in "
                   f"`{f['function']}` | {f['reason']} |")
    out += ["", *aside_table(aside)]
    return "\n".join(out) + "\n"


def aside_table(aside):
    if not aside:
        return []
    return ["## Rules the scan set aside", "",
            "Most call sites break these rules, so the scan reports no findings for them: "
            "not reviewed, not safe.", "",
            "| Project | Rule | Callee | Follow | Break |", "|---|---|---|---|---|",
            *(f"| {a['project']} | {a['pattern']} | `{a['callee']}` | {a['ok']} | {a['broken']} |"
              for a in aside)]


def _load(path, default):
    return json.loads(path.read_text()) if path.exists() else default
