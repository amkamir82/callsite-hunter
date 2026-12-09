"""Stage 2, select: keep the fixes that repair a call site, and learn the incorrect usage.

For each changed function, the code before and after the fix is compared:

  Type I   the fix starts checking a call's return value:
           `gdGetBuf(buf, n, ctx);` -> `if (gdGetBuf(buf, n, ctx) != n) return -1;`
  Type II  the fix adds a check on a call's arguments before the call:
           `f(vc, ch);` -> `if (ch) f(vc, ch);`  or  `if (color < 0) return; ... f(im, color);`

The call must exist before the fix too (same function, same arguments): a fix that adds a new
call or changes the function's prototype is out of scope, as in the SimCall paper.
The result for each fix is a list of patterns: the callee and what its correct use needs.
"""

import json
import logging
from collections import Counter
from pathlib import Path

from . import csyntax as cs

log = logging.getLogger(__name__)

NEXT_STATEMENTS = 3  # how far after `r = f(...)` a check on r may come


def fix_functions(cve_dir):
    """(info, function info, pre code, post code) for every function the fix modified."""
    info = json.loads((cve_dir / "info.json").read_text())
    for function in info.get("functions", []):
        if function.get("status") != "modified":
            continue
        pre = (cve_dir / function["before"]).read_text(errors="replace")
        post = (cve_dir / function["after"]).read_text(errors="replace")
        yield info, function, pre, post


class FunctionFix:
    """One function before and after the fix."""

    def __init__(self, pre, post):
        self.pre, self.post = cs.parse(pre), cs.parse(post)
        self.pre_calls = Counter(cs.call_key(c) for c in cs.calls(self.pre))
        pre_conditions = [(cond, stmt) for cond, stmt in cs.conditions(self.pre)]
        post_conditions = [(cond, stmt) for cond, stmt in cs.conditions(self.post)]
        pre_texts = Counter(cs.norm(cs.text(c)) for c, _ in pre_conditions)
        post_texts = Counter(cs.norm(cs.text(c)) for c, _ in post_conditions)
        # Conditions the fix added or changed, and the ones it removed or changed. Conditions
        # that are new only because the fix added #if/#ifdef branches around them are portability
        # changes, not checks, and are left out.
        pre_directives = {cs.directive(n) for n in cs.walk(self.pre) if cs.is_preprocessor_branch(n)}
        self.new_conditions = [
            (c, st) for c, st in _only_in(post_conditions, pre_texts)
            if not any(cs.is_preprocessor_branch(a) and cs.directive(a) not in pre_directives
                       for a in cs.ancestors(c))]
        self.removed_conditions = _only_in(pre_conditions, post_texts)

    def existed_before(self, call):
        return self.pre_calls[cs.call_key(call)] > 0

    def checked_before(self, call):
        """Was this call's return value already tested before the fix?"""
        key = cs.call_key(call)
        for c in cs.calls(self.pre):
            if cs.call_key(c) != key:
                continue
            if any(cs.checked_directly(c, cond) for cond, _ in cs.conditions(self.pre)):
                return True
            var = _result_variable(c)
            if var and any(_later_checks(c, var, None)):
                return True
        return False

    def type_one(self):
        """Calls whose return value the fix starts to check."""
        found = []
        for cond, stmt in self.new_conditions:
            for call in cs.calls(cond):
                if cs.checked_directly(call, cond) and self._in_scope(call) and \
                        not cs.is_arithmetic(cs.callee_name(call)):
                    found.append(self._type_one_pattern(call, call, cond, stmt))
        for call in cs.calls(self.post):
            var = _result_variable(call)
            if not var or not self._in_scope(call) or cs.is_arithmetic(cs.callee_name(call)):
                continue
            new = {_span(c) for c, _ in self.new_conditions}
            for cond, stmt, value in _later_checks(call, var, new):
                found.append(self._type_one_pattern(call, value, cond, stmt, variable=var))
        return found + self._output_checks()

    def _output_checks(self):
        """Calls whose output argument the fix starts to check: `get(&n, in); if (n < 0) fail;`.

        The call is the last one before the check that writes the value through `&value`, and
        nothing assigns the value in between.
        """
        found = []
        top_calls = [c for c in cs.calls(self.post) if cs.is_top_call(c) and self.existed_before(c)]
        out_params = cs.pointer_parameters(self.post)
        for cond, stmt in self.new_conditions:
            checked = cs.terms(cond) - self._old_terms(cond)
            for term in sorted(checked):
                writer = None
                for call in top_calls:
                    if call.end_byte > cond.start_byte:
                        break
                    index = _output_index(call, term, out_params)
                    if index is not None:
                        writer = (call, index)
                if writer is None or _assigned_between(self.post, term, writer[0].end_byte, cond.start_byte):
                    continue
                value = next(n for n in cs.walk(cond)
                             if n.type in cs.TERM_TYPES and cs.norm(cs.text(n)) == term)
                found.append(self._type_one_pattern(writer[0], value, cond, stmt, variable=term,
                                                    checked_value={"kind": "output", "index": writer[1]}))
        return found

    def type_two(self):
        """Calls the fix protects with a new check on their arguments."""
        found = []
        for cond, stmt in self.new_conditions:
            if stmt.type != "if_statement":
                continue
            checked = cs.terms(cond) - self._old_terms(cond)
            checked = {t for t in checked if not cs.only_null_checked(cond, t)}
            if not checked:
                continue
            body = stmt.child_by_field_name("consequence")
            if cs.has_exit(body):
                guarded, kind, failure = _calls_after(stmt), "early-exit", cs.summarize_branch(body)
            else:
                guarded, kind, failure = cs.calls(body), "enclosing", None
            for call in guarded:
                if not cs.is_top_call(call) or not self.existed_before(call) or \
                        cs.is_reporting(cs.callee_name(call)):
                    continue
                args, arg_nodes = cs.arguments(call), cs.argument_nodes(call)
                critical = {i: sorted(t for t in checked if cs.mentions(a, t)) for i, a in enumerate(args)}
                critical = {i: ts for i, ts in critical.items() if ts}
                if critical:
                    found.append({
                        "type": "II",
                        "callee": cs.callee_name(call),
                        "call": {"line": cs.line(call), "text": cs.text(call)},
                        "guard": {"kind": kind, "condition": cs.text(cond),
                                  "line": cs.line(cond), "on_failure": failure},
                        "critical_args": [_critical(i, ts, arg_nodes[i]) for i, ts in critical.items()],
                    })
        return found

    def _in_scope(self, call):
        return self.existed_before(call) and not self.checked_before(call)

    def _old_terms(self, cond):
        """Terms the condition this one replaced already checked (e.g. `a < 0` -> `a < 0 || b < 0`)."""
        new_terms = cs.terms(cond)
        best = max((cs.terms(old) for old, _ in self.removed_conditions),
                   key=lambda ts: len(ts & new_terms), default=set())
        return best if best & new_terms else set()

    def _type_one_pattern(self, call, value, cond, stmt, variable=None, checked_value=None):
        op, other = cs.comparison(value, cond)
        args = cs.arguments(call)
        if other is None:
            compared_to = None
        elif cs.norm(cs.text(other)) in args:
            compared_to = {"kind": "argument", "index": args.index(cs.norm(cs.text(other))),
                           "text": cs.text(other)}
        elif cs.is_literal(other):
            compared_to = {"kind": "constant", "text": cs.text(other)}
        else:
            compared_to = {"kind": "expression", "text": cs.text(other)}
        branch = stmt.child_by_field_name("consequence") if stmt.type == "if_statement" else None
        return {
            "type": "I",
            "callee": cs.callee_name(call),
            "call": {"line": cs.line(call), "text": cs.text(call)},
            "check": {"value": checked_value or {"kind": "return"},
                      "condition": cs.text(cond), "line": cs.line(cond), "variable": variable,
                      "operator": op, "compared_to": compared_to,
                      "on_failure": cs.summarize_branch(branch)},
        }


def select_fix(cve_dir):
    """Return (patterns, reason): the call-site patterns of one CVE fix, or why there are none."""
    patterns, saw_function, saw_new_condition = [], False, False
    for info, function, pre, post in fix_functions(cve_dir):
        saw_function = True
        fix = FunctionFix(pre, post)
        saw_new_condition |= bool(fix.new_conditions)
        offset = _line_offset(cve_dir, info, post)
        for pattern in _dedupe(fix.type_one() + fix.type_two()):
            for key in ("call", "check", "guard"):
                if key in pattern and offset:
                    pattern[key]["line"] += offset
            patterns.append({"cve": info["cve"], "commit": info["commit"], "file": info["file"],
                             "function": function["name"], **pattern})
    patterns = _group(patterns)
    if patterns:
        return patterns, None
    if not saw_function:
        return [], "no changed function"
    if not saw_new_condition:
        return [], "no new check"
    return [], "no existing call depends on the new check"


def select(collect_dir, out_dir, exits=()):
    """Run the select stage on every fix collected in stage 1. exits: the project's own calls
    that never return (csyntax.exit_names), so `if (bad) ERREXIT(...)` counts as a guard."""
    cs.set_exits(exits)
    final = collect_dir / "analyzer" / "final"
    out_dir.mkdir(parents=True, exist_ok=True)
    all_patterns, rows = [], []
    for cve_dir in sorted(p for p in final.iterdir() if (p / "info.json").exists()):
        try:
            patterns, reason = select_fix(cve_dir)
        except (OSError, ValueError, KeyError) as e:
            patterns, reason = [], f"error: {e}"
        for n, pattern in enumerate(patterns, 1):
            pattern["id"] = f"{pattern['cve']}#{n}"
        all_patterns += patterns
        types = "+".join(sorted({p["type"] for p in patterns}))
        callees = ",".join(sorted({p["callee"] for p in patterns}))
        rows.append((cve_dir.name, "call-site" if patterns else "out of scope", types, callees, reason or ""))

    ordered = sorted(all_patterns, key=lambda p: p["id"])
    (out_dir / "patterns.json").write_text(
        json.dumps([{"id": p.pop("id"), **p} for p in ordered], indent=1) + "\n")
    (out_dir / "fixes.tsv").write_text("cve\tverdict\ttype\tcallees\treason\n"
                                       + "".join("\t".join(r) + "\n" for r in rows))
    return rows, ordered


def _critical(index, checked, node):
    """A checked argument: what the check looks at, and the arithmetic it protects."""
    entry = {"index": index, "checked": checked, "shape": cs.arg_shape(node)}
    if "*" in entry["shape"]:
        entry["factors"] = cs.variable_factors(node)
    return entry


def _only_in(conditions, other_texts):
    remaining = Counter(other_texts)
    result = []
    for cond, stmt in conditions:
        key = cs.norm(cs.text(cond))
        if remaining[key] > 0:
            remaining[key] -= 1
        else:
            result.append((cond, stmt))
    return result


def _result_variable(call):
    """The variable a call's result is stored in: `r = f()` or `int r = f()`."""
    parent = call.parent
    while parent is not None and parent.type in ("parenthesized_expression", "cast_expression"):
        parent = parent.parent
    if parent is None:
        return None
    if parent.type == "assignment_expression" and parent.parent.type == "expression_statement":
        return cs.norm(cs.text(parent.child_by_field_name("left")))
    if parent.type == "init_declarator":
        declarator = parent.child_by_field_name("declarator")
        while declarator.type == "pointer_declarator":
            declarator = declarator.child_by_field_name("declarator")
        return cs.norm(cs.text(declarator))
    return None


def _later_checks(call, var, only):
    """Conditions in the next few statements that test var, before var is assigned again.

    Yields (condition, statement, node holding var). With only, just conditions in that set.
    """
    stmt = cs.enclosing_statement(call)
    for sibling in _following(stmt)[:NEXT_STATEMENTS]:
        for cond, owner in cs.conditions(sibling):
            if only is not None and _span(cond) not in only:
                continue
            for node in cs.walk(cond):
                if cs.norm(cs.text(node)) == var and node.type in cs.TERM_TYPES:
                    yield cond, owner, node
                    break
        if _assigns(sibling, var):
            return


def _output_index(call, term, out_params):
    """Index of the argument the call writes term through: `f(&term)`, or `f(p)` for term `*p`
    when p is a pointer parameter of the caller (an output the caller passes on)."""
    args = call.child_by_field_name("arguments")
    for i, arg in enumerate(a for a in args.named_children if a.type != "comment"):
        if arg.type == "pointer_expression" and cs.text(arg.child_by_field_name("operator")) == "&":
            if term == cs.norm(cs.text(arg.child_by_field_name("argument"))):
                return i
        elif term.startswith("*") and term[1:].strip("()") == cs.norm(cs.text(arg)) in out_params:
            return i
    return None


def _assigned_between(root, term, start, end):
    for n in cs.walk(root):
        if n.type == "assignment_expression" and start <= n.start_byte < end \
                and cs.norm(cs.text(n.child_by_field_name("left"))) == term:
            return True
    return False


def _span(node):
    return node.start_byte, node.end_byte


def _following(stmt):
    siblings, after = [], stmt.next_named_sibling
    while after is not None:
        if after.type != "comment":
            siblings.append(after)
        after = after.next_named_sibling
    return siblings


def _calls_after(stmt):
    """Calls in the statements after stmt in its block: the code an early exit protects."""
    return [c for s in _following(stmt) for c in cs.calls(s)]


def _assigns(node, var):
    return any(n.type == "assignment_expression"
               and cs.norm(cs.text(n.child_by_field_name("left"))) == var for n in cs.walk(node))


def _dedupe(patterns):
    seen, result = set(), []
    for p in patterns:
        key = (p["type"], p["callee"], p["call"]["line"],
               p.get("check", {}).get("line") or p.get("guard", {}).get("line"))
        if key not in seen:
            seen.add(key)
            result.append(p)
    return result


def _shape(pattern):
    """What makes two patterns the same rule: the callee and what its use needs."""
    if pattern["type"] == "I":
        check = pattern["check"]
        compared = check["compared_to"] or {}
        return ("I", pattern["callee"], tuple(check["value"].values()), check["operator"],
                compared.get("kind"), compared.get("index", cs.norm(compared.get("text", ""))))
    return ("II", pattern["callee"])


def _group(patterns):
    """Merge patterns with the same shape; each call site they came from becomes an example."""
    groups = {}
    for p in patterns:
        key = _shape(p) + (p["cve"],)
        example = {k: p.pop(k) for k in ("function", "call", "check", "guard") if k in p}
        group = groups.setdefault(key, {**p, **example, "examples": []})
        group["examples"].append(example)
        if p["type"] == "II" and group is not None and group.get("critical_args") is not p["critical_args"]:
            # Same callee guarded by several checks: the union of the arguments they check.
            merged = {a["index"]: a for a in group["critical_args"]}
            for a in p["critical_args"]:
                if a["index"] in merged:
                    old = merged[a["index"]]
                    merged[a["index"]] = {**old, "checked": sorted(set(old["checked"]) | set(a["checked"])),
                                          "shape": sorted(set(old["shape"]) | set(a["shape"]))}
                    if "factors" in old or "factors" in a:
                        merged[a["index"]]["factors"] = max(old.get("factors", 0), a.get("factors", 0))
                else:
                    merged[a["index"]] = a
            group["critical_args"] = [merged[i] for i in sorted(merged)]
    for group in groups.values():
        # The rule (check or guard) stays on the pattern, from its first example; more call
        # sites the same rule was learned from are listed in examples.
        if len(group["examples"]) == 1:
            group.pop("examples")
    return list(groups.values())


def _line_offset(cve_dir, info, function_code):
    """Line of the function in the fixed file, so pattern lines point into the real file."""
    post_file = cve_dir / ("post" + Path(info["file"]).suffix)
    try:
        index = post_file.read_text(errors="replace").find(function_code.strip())
    except OSError:
        return 0
    return post_file.read_text(errors="replace")[:index].count("\n") if index >= 0 else 0
