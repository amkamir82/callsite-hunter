"""Command line: one subcommand per pipeline stage."""

import argparse
import logging
import os
import signal
import sys
from collections import Counter
from pathlib import Path

from . import __version__, bench
from .backends.joern import JoernError
from .collect import collect, run_analyzer
from .fuzz import FuzzError
from .git import GitError
from .nvd import NVDSearch
from .scan import scan
from .select import select
from .triage import TOP, triage, triage_projects
from .verify import verify
from .workspace import DEFAULT_ROOT, Project, Workspace


def build_parser():
    parser = argparse.ArgumentParser(
        prog="callsite-hunter",
        description="Find new call-site vulnerabilities by learning from a project's past CVE fixes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--workdir", default=DEFAULT_ROOT, help=f"where results go (default: {DEFAULT_ROOT})")
    parser.add_argument("-v", "--verbose", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    p = commands.add_parser("collect", help="1. find the project's past CVEs and their fix commits")
    p.add_argument("project", help="GitHub project, e.g. libgd/libgd")
    p.add_argument("--keyword", action="append", dest="keywords",
                   help="NVD search keyword; repeat for more (default: the repository name)")
    p.add_argument("--max-functions", type=int, default=3,
                   help="skip fixes that change more functions than this (default: 3)")
    p.add_argument("--refresh-nvd", action="store_true", help="search NVD again instead of using the cache")
    p.add_argument("--skip-analyzer", action="store_true",
                   help="only pick the fix commits; don't run CVE-Datasets-Analyzer")
    p = commands.add_parser("select", help="2. keep call-site fixes and learn their incorrect-usage patterns")
    p.add_argument("project", help="GitHub project, e.g. libgd/libgd")
    p = commands.add_parser("scan", help="3. find call sites in the latest code that break a pattern")
    p.add_argument("project", help="GitHub project, e.g. libgd/libgd")
    p.add_argument("--refresh", action="store_true", help="rebuild the graph even if it is up to date")
    commands.add_parser("status", help="show how far each project in the work folder has got")
    p = commands.add_parser("triage", help="4. rank findings and fuzzing results, suggest what to do")
    p.add_argument("projects", nargs="+", metavar="project", help="GitHub project, e.g. libgd/libgd")
    p.add_argument("--top", type=int, default=TOP,
                   help="findings shown with full evidence (default: %(default)s); the rest are listed")
    p.add_argument("--out", metavar="DIR",
                   help="folder for the page that ranks several projects together (default: <workdir>/triage)")
    p = commands.add_parser("verify", help="5. fuzz the findings' call sites to see if the problem happens")
    p.add_argument("project", help="GitHub project, e.g. libgd/libgd")
    p.add_argument("--finding", type=int, action="append", dest="findings",
                   help="number of a finding in findings.json (from 1); repeat for more (default: all)")
    p.add_argument("--time", default="10m", help="fuzzing time per harness, e.g. 90s, 10m, 2h (default: 10m)")
    p.add_argument("--jobs", type=int, default=4, help="parallel fuzzer instances per harness (default: 4)")
    p.add_argument("--focus", action="store_true",
                   help="measure coverage only in functions on the way to the findings (AFL++ allowlist)")
    p.add_argument("--allow-empty-seed", action="store_true",
                   help="also fuzz harnesses that have no real seed inputs, from 64 zero bytes")
    p.add_argument("--inject-failure", action="store_true",
                   help="also run each unchecked call once with it reporting failure, in the local "
                        "test build only; results are listed apart, as 'under injected fault'")

    p = commands.add_parser("bench", help="test the rules on the code before and after past fixes")
    p.add_argument("projects", nargs="*", metavar="project",
                   help="GitHub projects (default: every project with collected fixes)")
    p.add_argument("--inputs", metavar="DIR",
                   help="work folder with the collected fixes and clones, only read (default: --workdir)")
    p.add_argument("--context", choices=bench.CONTEXTS, default="near",
                   help="what the graph covers: the fixed file with its headers and callees (near), "
                        "the fixed file alone (file), or the whole project (whole, slow)")
    p.add_argument("--joern-lock", metavar="FILE", help="lock file to hold while Joern runs")
    p.add_argument("--compare", metavar="DIR", help="an earlier bench work folder: list what changed")
    return parser


def parse_time(text):
    units = {"s": 1, "m": 60, "h": 3600}
    text = text.strip().lower()
    if text[-1:] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)


VERDICT_TEXT = {
    "no-harness": "not tested: no harness for it runs",
    "no-seeds": "not tested: its harness has no real seed inputs",
    "no-probe": "not observed: the call could not be instrumented",
    "not-reached": "not tested: no input ran the call",
    "reached-untested": "the call ran; there was no condition to test",
    "reached": "the call ran; the tested condition did not happen on these inputs",
    "condition-hit": "the tested condition happened; its effect was not judged",
    "memory-error": "a sanitizer error connected to the call",
}


def cmd_status(args):
    """One line per project: CVEs, fixes, patterns, call sites, findings, fuzzing and decisions."""
    import json
    from pathlib import Path

    def load(path, default=None):
        return json.loads(path.read_text()) if path.exists() else default

    root = Path(args.workdir)
    rows = []
    for folder in sorted(p for p in root.glob("*__*") if p.is_dir()):
        w = Workspace(Project(*folder.name.split("__", 1)), root)
        candidates = load(w.collect_dir / "candidates.json", [])
        final = w.collect_dir / "analyzer" / "final"
        fixes = sum(1 for p in final.iterdir() if p.is_dir()) if final.is_dir() else 0
        patterns = load(w.select_dir / "patterns.json")
        sites = load(w.scan_dir / "sites.json")
        findings = load(w.scan_dir / "findings.json")
        targets = load(w.verify_dir / "targets.json")
        items = load(w.triage_dir / "triage.json")
        fuzzed = sum(1 for t in targets or [] if "verdict" in t)
        decided = Counter((i["decision"] or i["suggested"]["decision"]) for i in items or [])
        rows.append((w.project.name, len(candidates), sum(1 for c in candidates if c.get("chosen")), fixes,
                     _n(patterns), _n(sites), _n(findings), fuzzed if targets is not None else "-",
                     " ".join(f"{k}:{v}" for k, v in sorted(decided.items())) or "-"))
    header = ("project", "CVEs", "fixes", "analyzed", "patterns", "sites", "findings", "fuzzed", "triage")
    widths = [max(len(str(r[i])) for r in [header, *rows]) for i in range(len(header))]
    for r in [header, *rows]:
        print("  ".join(str(v).ljust(w) for v, w in zip(r, widths, strict=True)))
    return 0


def _n(value):
    return "-" if value is None else len(value)


def cmd_bench(args):
    """Results go to <workdir>/<project>/bench/, the table to <workdir>/bench.txt."""
    import json
    from pathlib import Path

    root, inputs = Path(args.workdir), Path(args.inputs or args.workdir)
    if args.projects:
        projects = [Project.parse(p) for p in args.projects]
    else:
        projects = [Project(*p.name.split("__", 1)) for p in sorted(inputs.glob("*__*"))
                    if (p / "1-collect" / "analyzer" / "final").is_dir()]
    if not projects:
        raise ValueError(f"no collected fixes in {inputs}; run `collect` first")
    results, changes = {}, []
    for project in projects:
        out = Workspace(project, root).dir / "bench"
        results[project.name] = bench.run(Workspace(project, inputs), out, args.context, args.joern_lock)
        if args.compare:
            old = Workspace(project, args.compare).dir / "bench" / "gate.json"
            rows = json.loads(old.read_text()) if old.exists() else []
            changes += bench.compare(rows, results[project.name][0])
    text = bench.report(results)
    (root / "bench.txt").write_text(text + "\n")
    print(text)
    if args.compare:
        print(f"\n{len(changes)} rules changed since {args.compare}:")
        for (cve, kind, callee, code), before, after in changes:
            print(f"  {cve} {kind} {callee} `{code[:50]}`: {before} -> {after}")
    print(f"\nDetails: {root}/<project>/bench/gate.json and cross.json")
    return 0


def cmd_triage(args):
    workspaces = [Workspace(Project.parse(p), args.workdir) for p in args.projects]
    for workspace in workspaces:
        if not (workspace.scan_dir / "findings.json").exists():
            raise ValueError(f"no findings in {workspace.scan_dir}; run `scan` first")
    if len(workspaces) == 1 and not args.out:
        out, items = workspaces[0].triage_dir, triage(workspaces[0], args.top)
    else:
        out = Path(args.out or Path(args.workdir) / "triage")
        items = triage_projects(workspaces, out, args.top)
    print(f"\n{', '.join(str(w.project) for w in workspaces)}: {len(items)} items, the first {args.top}:")
    for i, item in enumerate(items[:args.top], 1):
        decision = item["decision"] or item["suggested"]["decision"]
        mark = "" if item["decision"] else " (suggested)"
        print(f"  {i:<3} {decision + mark:26} {item['file']}:{item['line']:<5} {item['title'][:60]}")
        print(f"      {item['suggested']['reason'][:110]}")
    print(f"Review: {out / 'review.md'} (private; fill in its decision boxes and run triage again)")
    return 0


def cmd_verify(args):
    workspace = Workspace(Project.parse(args.project), args.workdir)
    if not (workspace.scan_dir / "findings.json").exists():
        raise ValueError(f"no findings in {workspace.scan_dir}; run `scan` first")
    targets, other = verify(workspace, set(args.findings or []), parse_time(args.time), args.jobs, args.focus,
                            empty_seed=args.allow_empty_seed, inject=args.inject_failure)
    print(f"\n{workspace.project}:")
    for t in targets:
        verdict = t.get("verdict", "no-harness")
        counts = f"reached by {t['reached_by']}/{t['inputs']} inputs, hit by {t['hit_by']}" \
            if "inputs" in t else t.get("note", "")
        where = f"{t['file']}:{t['line']}"
        print(f"  #{t['finding']:<3} {where:28} {verdict:16} {VERDICT_TEXT[verdict]} ({counts})")
        for e in t.get("errors", []):
            print(f"        {e['kind']} in {e['where']} ({e['count']} inputs): {e['connection']}")
        if t.get("injected"):
            print(f"        {t['injected']['note']}")
    if other:
        print(f"  {len(other)} other sanitizer errors found on the way:")
        for e in other:
            print(f"        {e['kind']} in {e['where']} ({e['count']} inputs)")
    print(f"Details: {workspace.verify_dir / 'targets.json'}")
    return 0


def cmd_scan(args):
    workspace = Workspace(Project.parse(args.project), args.workdir)
    if not (workspace.select_dir / "patterns.json").exists():
        raise ValueError(f"no patterns in {workspace.select_dir}; run `select` first")
    commit, summary, findings = scan(workspace, refresh=args.refresh)
    print(f"\n{workspace.project} at {commit[:12]}:")
    print(f"  {'pattern':18} type callee                 sites  ok  find weak skip")
    for pid, kind, callee, c in summary:
        print(f"  {pid:18} {kind:4} {callee:22} {sum(c.values()):5} {c['ok']:3} {c['finding']:5} "
              f"{c['weak']:4} {c['skip']:4}")
    print(f"{len(findings)} findings to triage: {workspace.scan_dir / 'findings.json'}")
    return 0


def project_exits(workspace):
    """The project's calls that never return, from its latest source; saved for stage 3."""
    import json

    from . import csyntax
    from .scan import prepare_source
    workspace.scan_dir.mkdir(parents=True, exist_ok=True)
    prepare_source(workspace)
    exits = csyntax.exit_names(workspace.scan_dir / "src")
    workspace.select_dir.mkdir(parents=True, exist_ok=True)
    (workspace.select_dir / "exits.json").write_text(json.dumps(exits, indent=1) + "\n")
    return exits


def cmd_select(args):
    workspace = Workspace(Project.parse(args.project), args.workdir)
    if not (workspace.collect_dir / "analyzer" / "final").is_dir():
        raise ValueError(f"no collected fixes in {workspace.collect_dir}; run `collect` first")
    exits = project_exits(workspace)
    rows, patterns = select(workspace.collect_dir, workspace.select_dir, exits)
    call_site = [r for r in rows if r[1] == "call-site"]
    print(f"\n{workspace.project}: {len(call_site)} of {len(rows)} fixes repair a call site, "
          f"{len(patterns)} patterns")
    for cve, _, types, callees, _ in call_site:
        print(f"  {cve:16} type {types:5} {callees}")
    reasons = Counter(r[4] for r in rows if r[1] != "call-site")
    for reason, count in reasons.most_common():
        print(f"  out of scope {count:3}  {reason}")
    print(f"Details: {workspace.select_dir}")
    return 0


def cmd_collect(args):
    project = Project.parse(args.project)
    workspace = Workspace(project, args.workdir)
    search = NVDSearch(api_key=os.environ.get("NVD_API_KEY") or None)
    if not os.environ.get("NVD_API_KEY"):
        logging.warning("NVD_API_KEY is not set; NVD searches are limited to one every 6 seconds")

    candidates = collect(workspace, args.keywords or [project.repo], search, refresh_nvd=args.refresh_nvd)
    chosen = sum(1 for c in candidates if c.chosen)
    print(f"\n{project}: {len(candidates)} CVEs found, fix commit picked for {chosen}")
    reasons = Counter(c.reason.split(":")[0] for c in candidates if c.reason)
    for reason, count in reasons.most_common():
        print(f"  skipped {count:3}  {reason}")
    print(f"Details: {workspace.collect_dir / 'candidates.json'}")

    if args.skip_analyzer or not chosen:
        return 0
    if not os.environ.get("GITHUB_TOKEN"):
        logging.warning("GITHUB_TOKEN is not set; GitHub allows only 60 requests per hour")
    return run_analyzer(workspace, args.max_functions)


def main(argv=None):
    args = build_parser().parse_args(argv)
    # SIGTERM (kill, a closed terminal) becomes SystemExit, so cleanups such as stopping a
    # fuzzing container still run
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s")
    try:
        commands = {"collect": cmd_collect, "select": cmd_select, "scan": cmd_scan, "status": cmd_status,
                    "triage": cmd_triage, "verify": cmd_verify, "bench": cmd_bench}
        return commands[args.command](args)
    except (ValueError, JoernError, FuzzError, GitError) as e:
        logging.error("%s", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
