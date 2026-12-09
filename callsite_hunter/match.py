"""Check one call site in the graph against a pattern learned in stage 2.

Every check returns a verdict:
  ok       the call site uses the function correctly, as far as the pattern says
  finding  it misses what the fix added at the original call site
  weak     it has a check, but a different one than the fix used
  skip     the pattern doesn't apply (value passed on to the caller, constant argument, ...)
"""

import re

from .constants import evaluate
from .graph import ADDRESS_OF, ASSIGNMENT, norm

COMPARISONS = {
    "<operator>.equals": "==", "<operator>.notEquals": "!=", "<operator>.lessThan": "<",
    "<operator>.greaterThan": ">", "<operator>.lessEqualsThan": "<=",
    "<operator>.greaterEqualsThan": ">=",
}
NOT = "<operator>.logicalNot"
TERM_OPERATORS = {"<operator>.fieldAccess", "<operator>.indirectFieldAccess",
                  "<operator>.indirectIndexAccess", "<operator>.indexAccess", "<operator>.indirection"}


class Verdict(dict):
    def __init__(self, verdict, status, **detail):
        super().__init__(verdict=verdict, status=status, **detail)


# ---------------------------------------------------------------- terms


def is_term(m, nid):
    n = m.node(nid)
    if n["label"] == "IDENTIFIER":
        return True
    if n["label"] == "CALL":
        return n.get("name") in TERM_OPERATORS or not m.is_operator(nid)
    return False


def all_terms(m, nid):
    """Every variable, field, element, dereference and call in a subtree, at any depth."""
    return {norm(m.code(d)) for d in m.descendants(nid) if is_term(m, d)}


def top_terms(m, nid):
    """The outermost terms of an expression: for `gdImageSX(im) * 4` that is `gdImageSX(im)`,
    not `im`. A check on `im` (say `if (!im)`) does not check the size."""
    found, stack = [], [nid]
    while stack:
        d = stack.pop()
        if is_term(m, d):
            found.append(d)
        else:
            stack.extend(m.children.get(d, []))
    return found


def argument_terms(m, arg):
    """Top terms of an argument, plus those of the expression a variable in it was assigned
    from (`len = n * 4; f(buf, len)`: a check on n checks len too). Also tells whether a
    variable comes straight from a parameter of the function."""
    terms, from_parameter = set(), set()
    for t in top_terms(m, arg):
        terms.add(norm(m.code(t)))
        for d in m.descendants(t):
            if m.node(d)["label"] != "IDENTIFIER":
                continue
            for source, var in _origins(m, d, m.node(d).get("name")):
                src = m.node(source)
                if src["label"] == "METHOD_PARAMETER_IN":
                    from_parameter.add(var)
                parent = m.parent.get(source)
                if (src["label"] == "IDENTIFIER" and parent is not None
                        and m.node(parent).get("name") == ASSIGNMENT
                        and m.arguments(parent)[0] == source):
                    rhs = m.arguments(parent)[1]
                    terms |= {norm(m.code(x)) for x in top_terms(m, rhs)}
    return terms, sorted(from_parameter)


def _origins(m, use, var):
    """Where the value of var at this use was defined: parameters and assignments, found by
    following Joern's use-to-use data-flow edges backwards."""
    found, seen, stack = [], set(), [use]
    while stack:
        node = stack.pop()
        for source, v in m.ddg_in.get(node, []):
            if v != var or source in seen:
                continue
            seen.add(source)
            src = m.node(source)
            parent = m.parent.get(source)
            defines = src["label"] == "METHOD_PARAMETER_IN" or (
                parent is not None and m.node(parent).get("name") == ASSIGNMENT
                and m.arguments(parent)[0] == source)
            if defines:
                found.append((source, v))
            elif src["label"] == "IDENTIFIER":
                stack.append(source)
    return found


# ---------------------------------------------------------------- conditions


def branch_points(m, condition_root):
    """CFG nodes inside a condition where control splits, with the expression each one tests.
    `a < 0 || b > n` has two: `a < 0` and `b > n`."""
    points = []
    for d in m.descendants(condition_root):
        if len(m.succ.get(d, [])) >= 2:
            points.append(d)
    if not points:
        cfg = m.cfg_node(condition_root)
        if len(m.succ.get(cfg, [])) >= 2:
            points.append(cfg)
    return points


def all_branch_points(m):
    """(branch node, condition root) for every condition in the function."""
    for root in m.condition_of:
        for point in branch_points(m, root):
            yield point, root


def guards(m, point, target):
    """Does the branch at point decide whether target runs? It must come first on every path
    to target, and one of its branches must be unable to reach target."""
    if not m.dominates(point, target):
        return False
    return any(not _reaches(m, start, target, avoid=point) for start in m.succ.get(point, []))


def _reaches(m, start, target, avoid):
    seen, stack = set(), [start]
    while stack:
        n = stack.pop()
        if n == target:
            return True
        if n == avoid or n in seen:
            continue
        seen.add(n)
        if m.node(n).get("name") in m.exits:  # ERREXIT(...), exit(1): control ends here
            continue
        stack.extend(m.succ.get(n, []))
    return False


def tested_value(m, value_node, condition_root):
    """How a condition tests a value: (operator, other operand node or None)."""
    node = value_node
    while node != condition_root and node in m.parent:
        parent = m.parent[node]
        name = m.node(parent).get("name")
        if name in COMPARISONS:
            args = m.arguments(parent)
            other = args[1] if args and args[0] == node else (args[0] if args else None)
            return COMPARISONS[name], other
        if name == NOT:
            return "!", None
        node = parent
    return "truth", None


def directly_in_condition(m, call):
    """The condition root if the call's value is tested by it, as in `if (f(x) != n)`."""
    node = call
    while True:
        if node in m.condition_of:
            return node
        parent = m.parent.get(node)
        if parent is None or not (m.is_operator(parent) or m.is_transparent(parent)):
            return None
        if m.node(parent).get("name") == ASSIGNMENT and m.arguments(parent)[1] != node:
            return None
        node = parent


# ---------------------------------------------------------------- type I


def check_return(m, call, pattern, lookup=None):
    """Is the call's return value checked the way the fix checked it?"""
    root = directly_in_condition(m, call)
    parent, child = m.value_parent(call)
    if root is not None and not (parent is not None and m.node(parent).get("name") == ASSIGNMENT):
        return _compare(m, call, call, root, pattern)

    pnode = m.node(parent) if parent is not None else {}
    if pnode.get("label") == "RETURN":
        return Verdict("skip", "returned", detail="the value goes back to the caller")
    if pnode.get("name") == ASSIGNMENT and m.arguments(parent)[1] == child:
        return _check_stored(m, call, parent, pattern, directly_in_condition(m, parent))
    if parent is None or pnode.get("label") in ("BLOCK", "CONTROL_STRUCTURE"):
        return Verdict("finding", "ignored", detail="return value ignored")
    if pnode.get("label") == "CALL" and not m.is_operator(parent):
        return Verdict("skip", "passed-on", detail=f"passed to {pnode.get('name')}")
    return Verdict("finding", "used-unchecked", detail=f"used in `{m.code(parent)}` without a check")


def _check_stored(m, call, assignment, pattern, root=None):
    """`r = f(...)`: look at every check of r, and at how r is used. root is set when the
    assignment itself is tested, as in `while ((n = f(...)) != EOF)`."""
    lhs = m.arguments(assignment)[0]
    var = norm(m.code(lhs)) if m.is_operator(lhs) else (m.node(lhs).get("name") or norm(m.code(lhs)))
    uses = [d for d in _flow(m, lhs, var) if d != assignment
            and m.node(d)["label"] not in ("METHOD_RETURN", "METHOD_PARAMETER_OUT")]
    if not uses and m.node(lhs)["label"] == "IDENTIFIER":
        uses = _later_uses(m, assignment, var)
    verdicts = [_compare(m, call, assignment, root, pattern, variable=var)] if root is not None else []
    for use in uses:
        cond = m.enclosing_condition(use)
        if cond is not None:
            verdicts.append(_compare(m, call, use, cond[1], pattern, variable=var))
    ok = [v for v in verdicts if v["verdict"] == "ok"]
    if ok:
        return ok[0]
    counted = _used_as_count(m, uses)
    want_to = (pattern["check"].get("compared_to") or {})
    if counted is not None and want_to.get("kind") == "argument":
        # The fix compared the result with the requested size: it is a count. Code that goes
        # on with the count it actually got (`used += n`, `parse(buf, n)`) handles short reads.
        return Verdict("ok", "count-used", variable=var,
                       detail=f"{var} is used as the count actually read: `{m.code(counted)}`")
    if verdicts:
        return verdicts[0]
    if any(m.node(u)["label"] == "RETURN"
           or any(m.node(a)["label"] == "RETURN" for a in m.ancestors(u)) for u in uses):
        return Verdict("skip", "returned", detail=f"stored in {var} and returned to the caller")
    if not uses and m.is_operator(lhs) and "FieldAccess" in (m.node(lhs).get("name") or ""):
        return Verdict("skip", "stored-in-field", detail=f"stored in {m.code(lhs)}; it is used, or "
                       "checked, wherever that field is read")
    if not uses:
        return Verdict("finding", "stored-unused", detail=f"stored in {var} but never used")
    return Verdict("finding", "stored-unchecked", detail=f"stored in {var} and used without a check")


def _later_uses(m, start, var):
    """Fallback when Joern has no data-flow edge for a stored value (it misses some, for example
    a variable declared in a nested block): the later reads of the variable by name, up to the
    next assignment to it, along the control flow."""
    found, seen, stack = [], set(), list(m.succ.get(start, []))
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        node = m.node(n)
        if node.get("name") == ASSIGNMENT and m.arguments(n) and m.code(m.arguments(n)[0]) == var:
            found += [d for d in m.descendants(m.arguments(n)[1])
                      if m.node(d)["label"] == "IDENTIFIER" and m.node(d).get("name") == var]
            continue  # overwritten: later reads see the new value
        if node["label"] == "IDENTIFIER" and node.get("name") == var and n != start:
            found.append(n)
        stack.extend(m.succ.get(n, []))
    return found


def _flow(m, start, var):
    """Everywhere the value defined at start reaches. Joern links a definition to its first
    use and each use to the next, so the edges are followed transitively."""
    seen, stack = [], [start]
    while stack:
        node = stack.pop()
        for target, v in m.ddg_out.get(node, []):
            if v == var and target not in seen and target != start:
                seen.append(target)
                stack.append(target)
    return seen


COUNT_OPERATORS = {"<operator>.addition", "<operator>.subtraction", "<operator>.assignmentPlus",
                   "<operator>.assignmentMinus"}


def _used_as_count(m, uses):
    """A use of the value as a length: in + / - / += / -=, or as an argument of another call."""
    for use in uses:
        node = use
        while node in m.parent:
            parent = m.parent[node]
            pn = m.node(parent)
            if pn.get("name") in COUNT_OPERATORS:
                return parent
            if pn["label"] == "CALL" and not m.is_operator(parent) and not m.is_transparent(parent):
                return parent
            if pn["label"] != "CALL" or pn.get("name") == ASSIGNMENT:
                break
            node = parent
    return None


SCANF_FAMILY = {"scanf", "sscanf", "fscanf", "vscanf", "vsscanf", "vfscanf"}
CONVERSION_RE = re.compile(r"%(\*?)[-#0-9.]*(?:hh|h|ll|l|L|j|z|t)?([diouxXeEfgGaAcspn]|\[[^\]]*\])")


def scanf_conversions(m, call):
    """How many values a scanf-family call assigns: its format's conversions, without %*, %n."""
    for arg in m.arguments(call):
        if m.node(arg)["label"] == "LITERAL" and m.code(arg).startswith('"'):
            return sum(1 for star, conv in CONVERSION_RE.findall(m.code(arg).replace("%%", ""))
                       if not star and conv != "n")
    return None


def _compare(m, call, value_node, root, pattern, variable=None):
    op, other = tested_value(m, value_node, root)
    want = pattern["check"]
    want_to = want.get("compared_to") or {}
    site = {"condition": m.code(root), "line": m.node(root).get("line"), "operator": op}
    if variable:
        site["variable"] = variable
    if not want_to or want_to.get("kind") == "expression":
        return Verdict("ok", "checked", check=site)
    other_code = norm(m.code(m.strip(other))) if other is not None else None
    shown = m.code(other) if other is not None else op
    if want_to["kind"] == "argument":
        args = m.arguments(call)
        index = want_to["index"]
        expected = norm(m.code(m.strip(args[index]))) if index < len(args) else None
        if other_code is not None and other_code == expected or \
                _same_value(m.constant_value(other) if other is not None else None,
                            m.constant_value(args[index]) if index < len(args) else None):
            return Verdict("ok", "checked", check=site)
        return Verdict("weak", "checked-differently", check=site,
                       detail=f"compared with {shown!r}, the fix compares with argument {index + 1} "
                              f"({expected})")
    expected = norm(want_to.get("text"))
    if m.node(call).get("name") in SCANF_FAMILY:
        count = scanf_conversions(m, call)
        if count is not None:
            expected = str(count)  # the fix compared with its own format's count
    if other_code is not None and (other_code == expected or _same_value(
            m.constant_value(other), evaluate(expected, m.constants))):
        return Verdict("ok", "checked", check=site)
    return Verdict("weak", "checked-differently", check=site,
                   detail=f"compared with {shown!r}, expected {expected}")


def _same_value(a, b):
    return a is not None and a == b


def check_output(m, call, pattern, lookup=None):
    """Is the value the call writes through an argument checked before it is used?"""
    index = pattern["check"]["value"]["index"]
    args = m.arguments(call)
    if index >= len(args):
        return Verdict("skip", "arity-mismatch", detail=f"call has {len(args)} arguments")
    arg = m.strip(args[index])  # `(int *)&ch` -> `&ch`
    if m.node(arg).get("name") == ADDRESS_OF:
        term = norm(m.code(m.strip(m.arguments(arg)[0])))
    else:
        term = "*" + norm(m.code(arg))
    start = m.cfg_node(call)
    after = _reached_value(m, start, term)
    inside_call = set(m.descendants(call))
    for point, root in all_branch_points(m):
        # The value must be tested outside the call that writes it: in `if (!get(&n))` the
        # condition holds `&n` but tests only the return value. A loop condition such as
        # `i < n` uses n as a bound; it doesn't validate it.
        if _is_loop_condition(m, root):
            continue
        tested = {norm(m.code(d)) for d in m.descendants(root) if is_term(m, d) and d not in inside_call}
        if point in after and term in tested and m.dominates(start, point):
            check = {"condition": m.code(root), "line": m.node(root).get("line")}
            return Verdict("ok", "checked", check=check, value=term)
    occurrences = sorted((n for n in after if is_term(m, n) and norm(m.code(n)) == term),
                         key=lambda n: m.node(n).get("line", 0))
    used = [n for n in occurrences if use_kind(m, n) in RISKY_USES]
    pointer = term[1:] if term.startswith("*") else None
    if not used and pointer in {p["name"] for p in m.parameters}:
        # Written through the function's own output parameter: the caller uses the value.
        return Verdict("skip", "escapes-to-caller", value=term,
                       detail=f"{term} is returned to the caller through parameter {pointer}; "
                              "its callers decide whether it is checked")
    if not used:
        kinds = sorted({use_kind(m, n) for n in occurrences} - {"check"})
        return Verdict("skip", "no-risky-use", value=term,
                       detail=f"{term} is not used as an index, size, bound or in arithmetic"
                              + (f" (only: {', '.join(kinds)})" if kinds else ""))
    # Uses that only pass the value to a function which checks it itself are fine.
    unchecked = []
    for use in used:
        checker = _passed_to_checking_callee(m, use, lookup)
        if checker is None:
            unchecked.append(use)
    if not unchecked:
        return Verdict("ok", "callee-checks", value=term,
                       detail=f"{term} only goes to functions that check it: "
                              + _passed_to_checking_callee(m, used[0], lookup))
    first = unchecked[0]
    return Verdict("finding", "unchecked-output", value=term, use=use_kind(m, first),
                   detail=f"{term} is used as {use_kind(m, first)} without a check "
                          f"(line {m.node(first).get('line')}: `{m.code(_statement_of(m, first))}`)")


RISKY_USES = {"an index", "a size or argument", "a loop bound", "arithmetic"}
ARITHMETIC = {"<operator>.addition", "<operator>.subtraction", "<operator>.multiplication",
              "<operator>.division", "<operator>.shiftLeft", "<operator>.assignmentPlus",
              "<operator>.assignmentMinus", "<operator>.assignmentMultiplication"}
INDEXING = {"<operator>.indexAccess", "<operator>.indirectIndexAccess"}


def _is_loop_condition(m, root):
    ctrl = m.condition_of.get(root)
    return ctrl is not None and m.node(ctrl).get("control") in ("FOR", "WHILE", "DO")


def use_kind(m, node):
    """How an occurrence of a value is used: written, copied, indexed with, passed on, ..."""
    cond = m.enclosing_condition(node)
    if cond is not None:
        return "a loop bound" if _is_loop_condition(m, cond[1]) else "check"
    child, parent = node, m.parent.get(node)
    while parent is not None and m.is_transparent(parent):
        child, parent = parent, m.parent.get(parent)
    if parent is None:
        return "other"
    pn = m.node(parent)
    name = pn.get("name")
    args = m.arguments(parent) if pn["label"] == "CALL" else []
    if name == ASSIGNMENT:
        return "written" if args and args[0] == child else "copied"
    if name in INDEXING:
        return "an index" if len(args) > 1 and args[1] == child else "indexed"
    if name in ARITHMETIC:
        return "arithmetic"
    if pn["label"] == "CALL" and not m.is_operator(parent):
        return "a size or argument"
    return "other"


def _reached_value(m, start, term):
    """CFG nodes the value written at start can reach: the walk stops at assignments to term,
    which replace the value (reaching definitions)."""
    seen, stack = set(), list(m.succ.get(start, []))
    while stack:
        node = stack.pop()
        if node in seen or node == start:
            continue
        seen.add(node)
        n = m.node(node)
        if n.get("name") == ASSIGNMENT and m.arguments(node) and \
                norm(m.code(m.strip(m.arguments(node)[0]))) == term:
            continue  # overwritten here
        stack.extend(m.succ.get(node, []))
    return seen


def _statement_of(m, nid):
    node = nid
    while node in m.parent and m.node(m.parent[node])["label"] not in ("BLOCK", "CONTROL_STRUCTURE",
                                                                         "METHOD"):
        node = m.parent[node]
    return node


def _passed_to_checking_callee(m, use, lookup):
    """If the use is an argument of a call to a function that checks that parameter itself,
    return a description of that check."""
    child, parent = use, m.parent.get(use)
    while parent is not None and m.is_transparent(parent):
        child, parent = parent, m.parent.get(parent)
    if parent is None or m.node(parent)["label"] != "CALL" or m.is_operator(parent):
        return None
    name = m.node(parent).get("name")
    callee = lookup(name) if lookup else None
    index = m.node(child).get("arg_index", 0) - 1
    if callee is None or index < 0:
        return None
    found = callee_checks(callee, index, lookup)
    return f"{name} checks it (`{found['condition']}`, {found['file']}:{found['line']})" if found else None


# ---------------------------------------------------------------- type II


def callee_checks(callee, index, lookup=None, depth=3):
    """Callee summary: does the callee check its parameter at index itself, before using it?

    Returns the condition that does, or None. When it does, callers need no check of their own
    (e.g. gdImageSetPixel handles any color value itself). A callee that only hands the
    parameter on (`consume(a, n) { return filter_consume(a->f, n); }`) is followed, with
    lookup, up to depth calls down.
    """
    params = [p for p in callee.parameters if p.get("index") == index + 1]
    if not params:
        return None
    name = params[0]["name"]
    uses = [n for n, node in callee.nodes.items()
            if node["label"] == "IDENTIFIER" and node.get("name") == name
            and callee.enclosing_condition(n) is None and (n in callee.succ or n in callee.pred)]
    for point, root in all_branch_points(callee):
        if uses and name in {callee.node(d).get("name") for d in callee.descendants(point)} \
                and all(guards(callee, point, u) for u in uses):
            return {"condition": callee.code(root), "line": callee.node(root).get("line"),
                    "function": callee.name, "file": callee.file}
    if lookup is None or depth <= 1:
        return None
    # handed on unchanged as an argument to every use: the next function's check counts
    passed = []
    for u in uses:
        parent = callee.parent.get(u)
        if parent is None or callee.node(parent)["label"] != "CALL" or callee.is_operator(parent):
            return None
        passed.append((callee.node(parent).get("name"), callee.arguments(parent).index(u)
                       if u in callee.arguments(parent) else None))
    for next_name, next_index in set(passed):
        inner = lookup(next_name) if next_index is not None else None
        found = inner and callee_checks(inner, next_index, lookup, depth - 1)
        if not found:
            return None
    return found if passed else None


def arg_shape(m, arg):
    """The arithmetic that makes an argument risky: `*`, `+`, `-` or `<<` on a variable."""
    shapes = set()
    for d in m.descendants(arg):
        name = m.node(d).get("name")
        op = {"<operator>.multiplication": "*", "<operator>.addition": "+",
              "<operator>.subtraction": "-", "<operator>.shiftLeft": "<<"}.get(name)
        if op and not all(m.is_constant(a) for a in m.arguments(d)):
            shapes.add(op)
    return shapes


def variable_factors(m, arg):
    """How many non-constant factors the largest product in the argument has:
    `w * 4 * h` has 2, `n * sizeof(int)` has 1. One variable factor times constants rarely
    overflows a size_t; two variables multiplied together is what CVE-2016-7568 guarded."""
    best = 0
    for d in m.descendants(arg):
        if m.node(d).get("name") != "<operator>.multiplication":
            continue
        operands, stack = [], [d]
        while stack:
            x = m.strip(stack.pop())
            if m.node(x).get("name") == "<operator>.multiplication":
                stack.extend(m.arguments(x))
            else:
                operands.append(x)
        best = max(best, sum(1 for o in operands if not m.is_constant(o)))
    return best


def check_arguments(m, call, pattern, callee=None):
    """Are the arguments the fix checks protected by a check before this call?"""
    args = m.arguments(call)
    target = m.cfg_node(call)
    results, missing = [], []
    for critical in pattern["critical_args"]:
        index = critical["index"]
        if index >= len(args):
            return Verdict("skip", "arity-mismatch", detail=f"call has {len(args)} arguments")
        arg = args[index]
        if m.is_constant(arg):
            results.append({"index": index, "code": m.code(arg), "status": "constant"})
            continue
        wanted = set(critical.get("shape", []))
        if wanted and not wanted & arg_shape(m, arg) or \
                "*" in wanted and variable_factors(m, arg) < min(critical.get("factors", 1), 2):
            results.append({"index": index, "code": m.code(arg), "status": "other-shape"})
            continue
        terms, from_parameter = argument_terms(m, arg)
        guard = None
        for point, root in all_branch_points(m):
            if all_terms(m, point) & terms and guards(m, point, target):
                guard = {"condition": m.code(root), "line": m.node(root).get("line")}
                break
        entry = {"index": index, "code": m.code(arg), "status": "guarded" if guard else "unguarded"}
        if guard:
            entry["guard"] = guard
        if from_parameter:
            entry["from_parameter"] = from_parameter
        results.append(entry)
        if not guard:
            missing.append(entry)
    if all(r["status"] in ("constant", "other-shape") for r in results):
        status = "constant" if all(r["status"] == "constant" for r in results) else "other-shape"
        return Verdict("skip", status, arguments=results,
                       detail="the checked arguments are constants" if status == "constant"
                       else "the arguments don't have the arithmetic the fix guarded")
    if missing:
        return Verdict("finding", "missing-guard", arguments=results,
                       detail="no check before the call on " + ", ".join(f"`{e['code']}`" for e in missing))
    return Verdict("ok", "guarded", arguments=results)


def check(m, call, pattern, callee=None, lookup=None):
    """Check one call site. callee is the callee's own graph if the project defines it;
    lookup(name) gives the graph of other functions the project defines, if exported."""
    if pattern["type"] == "II":
        if callee is not None:
            checked_inside = {c["index"]: callee_checks(callee, c["index"], lookup)
                              for c in pattern["critical_args"]}
            if all(checked_inside.values()):
                first = next(iter(checked_inside.values()))
                where = "itself" if first["function"] == callee.name else f"in {first['function']}"
                return Verdict("skip", "callee-checks",
                               detail=f"{callee.name} checks it {where}: `{first['condition']}` "
                                      f"({first['file']}:{first['line']})")
        return check_arguments(m, call, pattern)
    if pattern["check"]["value"]["kind"] == "output":
        return check_output(m, call, pattern, lookup)
    return check_return(m, call, pattern, lookup)
