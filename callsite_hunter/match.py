"""Check one call site in the graph against a pattern learned in stage 2.

Every check returns a verdict:
  ok       the call site uses the function correctly, as far as the pattern says
  finding  it misses what the fix added at the original call site
  weak     it has a check, but not one shown to be enough for what the fix rejects
  skip     the pattern doesn't apply (value passed on to the caller, constant argument, ...)

and says about the guard, in guard_status: none, unknown (there is one, but it isn't shown to be
enough) or sufficient. handled_by names what else makes the site safe, when it isn't a check of
the value itself. What the fix rejects comes from rules.py, what values are possible at the call
from values.py.
"""

import re

from . import csyntax, rules, values
from .constants import type_size
from .graph import ADDRESS_OF, ASSIGNMENT, norm
from .values import COMPARISONS, RULES_OUT, SWAPPED

NOT = "<operator>.logicalNot"
LOGICAL = {"<operator>.logicalAnd", "<operator>.logicalOr"}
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


# What a helper that answers a question about sizes or ranges is called.
HELPER_RE = re.compile(r"overflow|check|valid|limit|range|bound|exceed|fits?(_|$)|sanity|safe|ckd_|"
                       r"too_?(big|large|long)|^is[A-Z_]", re.I)


def tested_terms(m, nid):
    """The terms a condition asks about. `malloc(n) == NULL` tests what malloc returned, not n;
    `overflows(n, 4)` does test n."""
    if nid not in m.tested:
        m.tested[nid] = frozenset(_find_tested_terms(m, nid))
    return m.tested[nid]


def _find_tested_terms(m, nid):
    found, stack = set(), [nid]
    while stack:
        d = stack.pop()
        if is_term(m, d):
            found.add(norm(m.code(d)))
        name = m.node(d).get("name") or ""
        if m.node(d)["label"] == "CALL" and not m.is_operator(d) and m.expansion(d) is None \
                and not HELPER_RE.search(name):
            continue
        stack.extend(m.children.get(d, []))
    return found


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
    if m.branch_points is None:
        m.branch_points = [(p, root) for root in m.condition_of for p in branch_points(m, root)]
    return m.branch_points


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
    verdict = _check_return(m, call, pattern)
    if verdict["verdict"] in ("finding", "weak") and \
            rules.is_own_limit(rules.result_requirement(pattern, m.constants)):
        found = _own_limit(m, call)
        if found is not None:
            return found
    if verdict["verdict"] == "finding":
        earlier = _checked_before(m, call, pattern)
        if earlier:
            return Verdict("ok", "checked", check=earlier["check"], guard_status="sufficient",
                           handled_by="the same question was asked and checked before")
    return verdict


def _own_limit(m, call):
    """The fix limits one value the callee read. Another value it reads makes the same mistake
    only if it ends up as a size, an index or a loop bound without any limit. None if it does."""
    uses = _all_uses(m, call)
    limited = next((found[1] for u in uses for found in [m.enclosing_condition(u)]
                    if found and not _is_loop_condition(m, found[1])
                    and _has_order(m, u, found[1])), None)
    if limited is not None:
        return Verdict("weak", "limited", check=_shown(m, limited), guard_status="unknown",
                       detail="the rule is about a value without any limit; this one has a limit, "
                              "which is not compared with the fix's")
    if not any(_is_size_use(m, u) for u in uses):
        return Verdict("skip", "no-risky-use", guard_status="none",
                       detail="the fix limits a value used as a size; this one isn't seen to be "
                              "used as a size, an index or a loop bound")
    return None


def _all_uses(m, call, depth=3):
    """The uses of a call's result, also after it is copied or computed with."""
    found, todo, seen = [call], [(call, depth)], set()
    while todo:
        node, depth = todo.pop()
        assignment = next((a for a in m.ancestors(node) if m.node(a).get("name") == ASSIGNMENT), None)
        if assignment is None or assignment in seen or depth == 0:
            continue
        seen.add(assignment)
        lhs = m.arguments(assignment)[0]
        if node in set(m.descendants(lhs)):
            continue
        var = norm(m.code(lhs)) if m.is_operator(lhs) else (m.node(lhs).get("name") or norm(m.code(lhs)))
        uses = [u for u in _flow(m, lhs, var) if u != assignment] or _later_uses(m, assignment, var)
        found += uses
        todo += [(u, depth - 1) for u in uses]
    return found


def _has_order(m, use, root):
    """Is this use compared with something by size, other than with zero?"""
    op, other = _tested(m, use, root)
    return op in ("<", ">", "<=", ">=") and (other is None or m.constant_value(other) != 0)


INDEX_NAME_RE = re.compile(r"index|offset|position", re.I)  # `set_index(x, n)`: stored to index with


def _is_size_use(m, use):
    found = m.enclosing_condition(use)
    if found is not None and _is_loop_condition(m, found[1]):
        return True
    child = use
    for parent in m.ancestors(use):
        n = m.node(parent)
        if n["label"] == "CALL":
            args = m.arguments(parent)
            if n.get("name") in INDEXING and len(args) > 1 and args[1] == child:
                return True
            if n.get("name") == SHAPE_NAMES["+"] and any(
                    _is_pointer(m, a) for a in args if a != child):  # `table + i`
                return True
            if not m.is_operator(parent) and (csyntax.takes_size(n.get("name") or "")
                                              or INDEX_NAME_RE.search(n.get("name") or "")):
                return True
        elif n["label"] in ("BLOCK", "CONTROL_STRUCTURE"):
            return False
        child = parent
    return False


def _is_pointer(m, nid):
    """By the declared type of a variable, or of a field of that name."""
    nid = m.strip(nid)
    types = {m.node(nid).get("type") or ""}
    if "FieldAccess" in (m.node(nid).get("name") or "") and m.types is not None:
        types |= m.types.fields.get(m.code(m.arguments(nid)[-1]), set())
    return any(t.rstrip().endswith(("*", "]")) for t in types)


def _check_return(m, call, pattern):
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
        return Verdict("finding", "ignored", guard_status="none", detail="return value ignored")
    if pnode.get("label") == "CALL" and not m.is_operator(parent):
        return Verdict("skip", "passed-on", detail=f"passed to {pnode.get('name')}")
    computed = _check_computed(m, call, pattern)
    if computed is not None:
        return computed
    return Verdict("finding", "used-unchecked", guard_status="none",
                   detail=f"used in `{m.code(parent)}` without a check")


def _check_computed(m, call, pattern):
    """`left = size_of(f) - used; if (n > left) return;` checks n against size_of(f). Only for
    values the fix used as the limit of something else; a check of a computed value says little
    about whether the result itself was an error."""
    if not _is_limit(rules.result_requirement(pattern, m.constants)):
        return None
    node = call
    while node in m.parent and (m.is_operator(m.parent[node]) or m.is_transparent(m.parent[node])):
        node = m.parent[node]
        args = m.arguments(node)
        if m.node(node).get("name") != ASSIGNMENT:
            continue
        lhs = args[0]
        for use in _flow(m, lhs, m.node(lhs).get("name") or norm(m.code(lhs))):
            found = m.enclosing_condition(use)
            if found and _tested(m, use, found[1])[0] in ("<", ">", "<=", ">="):
                return Verdict("ok", "checked", guard_status="sufficient",
                               check={"condition": m.code(found[1]), "line": m.node(found[1]).get("line")},
                               handled_by=f"`{m.code(lhs)}`, computed from it, is used as a limit")
        break
    return None


def _is_limit(requirement):
    """Did the fix compare something of its own with the value, as in `length > size_of(f)`?"""
    return (requirement is not None and requirement.kind == "value"
            and requirement.number is None and not requirement.names
            and not rules.is_name_of_limit(requirement.text) and requirement.operator in "<=>=")


def _checked_before(m, call, pattern):
    """The verdict of an earlier identical call whose check decides whether this one runs. Only
    for functions that read: a second `read(f)` gives the next value."""
    name = m.node(call).get("name")
    if m.types is None or name not in m.types.readers:
        return None
    text, target = values.of(m).text(call), m.cfg_node(call)
    for other in m.calls(name):
        found = m.enclosing_condition(other)
        if other == call or found is None or values.of(m).text(other) != text:
            continue
        if any(guards(m, p, target) for p in branch_points(m, found[1])):
            verdict = _check_return(m, other, pattern)
            if verdict["verdict"] == "ok" and "check" in verdict:
                return verdict
    return None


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
    for use in _value_nodes(m, uses, var):
        cond = m.enclosing_condition(use)
        if cond is not None:
            verdicts.append(_compare(m, call, use, cond[1], pattern, variable=var))
    ok = [v for v in verdicts if v["verdict"] == "ok"]
    if ok:
        early = _used_before_check(m, assignment, var, pattern)
        if early is not None:
            return Verdict("finding", "stored-unchecked", variable=var, guard_status="none",
                           detail=f"{var} is checked, but `{m.code(_statement_of(m, early))[:80]}` (line "
                                  f"{m.node(early).get('line')}) can use it before")
        return ok[0]
    counted = _used_as_count(m, uses)
    want_to = (pattern["check"].get("compared_to") or {})
    if counted is not None and want_to.get("kind") == "argument":
        # The fix compared the result with the requested size: it is a count. Code that goes
        # on with the count it actually got (`used += n`, `parse(buf, n)`) handles short reads.
        return Verdict("ok", "count-used", variable=var, guard_status="sufficient",
                       handled_by="the code goes on with the count it got",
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
        return Verdict("finding", "stored-unused", guard_status="none",
                       detail=f"stored in {var} but never used")
    return Verdict("finding", "stored-unchecked", guard_status="none",
                   detail=f"stored in {var} and used without a check")


def _used_before_check(m, assignment, var, pattern):
    """A use of a pointer that may be NULL, reached from the assignment past every test of it. In a
    loop the test may only come in the next round."""
    want = rules.result_requirement(pattern, m.constants)
    if want is None or want.operator != "==" or want.number != 0 or "NULL" not in want.text:
        return None
    # by name: Joern's data flow misses some uses of fields
    nodes = [n for n in m.nodes if is_term(m, n) and norm(m.code(n)) == var]
    tests = {p for u in nodes for found in [m.enclosing_condition(u)] if found
             for p in branch_points(m, found[1])}
    region, stack = set(), list(m.succ.get(assignment, []))
    while stack:
        node = stack.pop()
        if node in region or node in tests:
            continue
        region.add(node)
        if m.node(node).get("name") != ASSIGNMENT or norm(m.code(m.arguments(node)[0])) != var:
            stack.extend(m.succ.get(node, []))
    for use in nodes:
        parent, child = m.value_parent(use)
        if m.enclosing_condition(use) is None and m.cfg_node(use) in region and parent is not None \
                and m.node(parent)["label"] == "CALL" and (
                    not m.is_operator(parent) or m.node(parent).get("name") in DEREFERENCES
                    and m.arguments(parent)[0] == child):
            return use
    return None


def _value_nodes(m, uses, var):
    """The uses that are the variable itself. Joern's data flow also gives the expressions around
    it: for `c == 9` both `c` and the comparison, whose own outcome is no test of c."""
    found = []
    for use in uses:
        inside = [d for d in m.descendants(use) if norm(m.code(d)) == var]
        found += [d for d in inside or [use] if d not in found]
    return found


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


def _tested(m, value_node, root):
    """How a condition tests a value: (operator with the value on the left, other side)."""
    node = value_node
    while node != root and node in m.parent:
        parent = m.parent[node]
        name = m.node(parent).get("name")
        if name in COMPARISONS:
            args = m.arguments(parent)
            if args and args[0] == node:
                return COMPARISONS[name], args[1]
            return SWAPPED[COMPARISONS[name]], args[0] if args else None
        if name == NOT:
            return "!", None
        node = parent
    return "truth", None


def _tests_something_else(m, value_node, root):
    """Is the value only an input of what the condition tests: `is_space(c)`, `(c & 1) == 0`?"""
    node = value_node
    while node != root and node in m.parent:
        node = m.parent[node]
        name = m.node(node).get("name")
        if name in COMPARISONS or name == NOT:
            return False
        if m.node(node)["label"] == "CALL" and not m.is_transparent(node) and name != ASSIGNMENT \
                and name not in LOGICAL:
            return True
    return False


def _compare(m, call, value_node, root, pattern, variable=None):
    """Does this condition tell the results the fix rejects from the others?"""
    op, other = _tested(m, value_node, root)
    site = {"condition": m.code(root), "line": m.node(root).get("line"), "operator": op}
    if variable:
        site["variable"] = variable
    want = rules.result_requirement(pattern, m.constants)
    shown = m.code(other) if other is not None else op

    def enough():
        return Verdict("ok", "checked", check=site, guard_status="sufficient")

    def unsure(expected):
        return Verdict("weak", "checked-differently", check=site, guard_status="unknown",
                       detail=f"compared with {shown!r}, {expected}")

    if want is None:
        return enough()  # the fix only asks whether the value is set
    if _tests_something_else(m, value_node, root) and not (
            _is_limit(want) and op in ("<", ">", "<=", ">=")):
        return unsure("only through something computed from it")
    if want.kind == "argument":
        args, index = m.arguments(call), want.index
        if index >= len(args):
            return unsure(f"the fix compares with argument {index + 1}")
        v = values.of(m)
        if other is not None and (v.text(other) == v.text(args[index]) or _same_value(
                m.constant_value(other), m.constant_value(args[index]))):
            return enough()
        return unsure(f"the fix compares with argument {index + 1} ({norm(m.code(args[index]))})")
    number = want.number
    fails = want.operator
    if m.node(call).get("name") in SCANF_FAMILY:
        count = scanf_conversions(m, call)
        if count is not None:
            number, fails = count, "!=" if op in ("==", "!=") else "<"  # its own format's count
    if number is not None:
        tested = 0 if other is None else values.number(m.code(m.strip(other)), m.constants)
        if tested is None and other is not None:
            tested = m.constant_value(other)
        if tested is None:
            if op in ("==", "!=") and not _can_fail(m, other, root, fails, number):
                return enough()  # equal to a value that isn't a failure
        elif separates({"!": "==", "truth": "!="}.get(op, op), tested, fails, number,
                       _leaves(m, value_node, root)):
            return enough()
        return unsure(f"expected {want.text or number}")
    if _is_limit(want):
        # compared with a variable of the fixed function: here another one plays that role
        return enough() if op in ("<", ">", "<=", ">=") else unsure(f"expected {want.text}")
    if other is not None and want.same_bound(values.of(m), other):
        return enough()
    if want.names or rules.is_name_of_limit(want.text):
        return unsure(f"expected {want.text}")
    return enough() if op not in ("truth", "!") else unsure(f"expected {want.text}")


def _can_fail(m, node, root, operator, number):
    """Could this other side of an equality itself be a failure value? `(ssize_t) length` with
    an unsigned length is never the negative error value."""
    v = values.of(m)
    return not v.excluded(v.inner(node), m.cfg_node(root), values.Failure(operator, number))


def _holds(value, op, bound):
    return {"==": value == bound, "!=": value != bound, "<": value < bound, "<=": value <= bound,
            ">": value > bound, ">=": value >= bound}[op]


def separates(op, tested, fails, number, leaves=None):
    """Does the test `x op tested` split off all failing values (`x fails number`)? leaves tells
    for which outcome the code gives up; the other outcome must then hold no failure."""
    if fails == "!=":
        leaves = None  # only one value is right, so testing for it tells them apart either way
    samples = {n + d for n in (tested, number) for d in (-1, 0, 1)} | {-2 ** 40, 2 ** 40}
    for outcome in (True, False):
        if outcome == leaves:
            continue
        passing = [x for x in samples if _holds(x, op, tested) == outcome]
        if any(_holds(x, fails, number) for x in passing):
            continue
        # `if (n == 0)` picks one good value; that says nothing about how the others go on
        if leaves is None and len(passing) == 1 and fails != "!=":
            continue
        return True
    return False


def _leaves(m, value_node, root):
    """The outcome of the test on which the statement's body gives up (return, goto, ...), or
    None if the body does something else."""
    ctrl = m.condition_of.get(root)
    if ctrl is None or m.node(ctrl).get("control") != "IF":
        return None
    v = values.of(m)
    for point in branch_points(m, root):
        inside = set(m.descendants(point))
        if value_node not in inside and point != m.cfg_node(root):
            continue
        taken = v.truth_edge(point, root)
        other = next((s for s in m.succ[point] if s != taken), None)
        negated = m.node(point).get("name") == NOT
        for node, outcome in ((taken, True), (other, False)):
            if node is not None and _in_body(m, node, ctrl) and not _reaches(m, node, other if
                                                                            outcome else taken, point):
                if negated or len(m.succ[point]) != 2:
                    return None
                return outcome
    return None


def _in_body(m, node, ctrl):
    return any(a == ctrl for a in m.ancestors(node)) and m.enclosing_condition(node) is None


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
    tests = _output_tests(m, call, term, after)
    occurrences = sorted((n for n in after if is_term(m, n) and norm(m.code(n)) == term),
                         key=lambda n: m.node(n).get("line", 0))
    used = [n for n in occurrences if use_kind(m, n) in RISKY_USES]
    pointer = term[1:] if term.startswith("*") else None
    if not used and not tests and pointer in {p["name"] for p in m.parameters}:
        # Written through the function's own output parameter: the caller uses the value.
        return Verdict("skip", "escapes-to-caller", value=term,
                       detail=f"{term} is returned to the caller through parameter {pointer}; "
                              "its callers decide whether it is checked")
    if not used and not tests:
        kinds = sorted({use_kind(m, n) for n in occurrences} - {"check"})
        return Verdict("skip", "no-risky-use", value=term,
                       detail=f"{term} is not used as an index, size, bound or in arithmetic"
                              + (f" (only: {', '.join(kinds)})" if kinds else ""))
    want = rules.result_requirement(pattern, m.constants)
    failure = want.failure(m, call) if want else None
    v = values.of(m, lookup)
    if tests and (failure is None or all(v.excluded(u, m.cfg_node(u), failure, write=start) for u in used) and
                  (used or any(_rejects(m, point, root, term, failure) for point, root in tests))):
        return Verdict("ok", "checked", check=_shown(m, tests[0][1]), value=term,
                       guard_status="sufficient")
    # Uses that only pass the value to a function which checks it itself are fine.
    unchecked, checker = [], None
    for use in used:
        found = _passed_to_checking_callee(m, use, lookup, want)
        if found is None:
            unchecked.append(use)
        checker = checker or found
    if used and not unchecked:
        return Verdict("ok", "callee-checks", value=term, guard_status="sufficient",
                       handled_by=checker, detail=f"{term} only goes to functions that check it: "
                       + checker)
    if used and pattern["check"].get("result_test_helps") and \
            all(_result_protects(m, call, u, index) for u in unchecked):
        return Verdict("ok", "result-checked", value=term, guard_status="sufficient",
                       handled_by="the call's own return value is checked before the value is used")
    unset = failure is not None and failure.operator == "==" and failure.number == 0
    if unset and not tests and all(_result_protects(m, call, u, index) for u in unchecked):
        # Lower, but not gone: the fixed function may have had this test too. Only for a rule about
        # a missing value. Written is not valid: a successful call may store a number that is too large.
        return Verdict("weak", "result-tested", value=term, guard_status="none",
                       handled_by="the call's own return value is checked before the value is used",
                       detail=f"{term} is used without a check of its own, but only after the "
                              "result of the call was tested")
    if tests:
        return Verdict("weak", "checked-differently", check=_shown(m, tests[0][1]), value=term,
                       guard_status="unknown",
                       detail=f"{term} is checked, but not shown to be enough for the rule "
                              f"(fails when {want.operator} {want.text})")
    first = unchecked[0]
    return Verdict("finding", "unchecked-output", value=term, use=use_kind(m, first),
                   guard_status="none",
                   detail=f"{term} is used as {use_kind(m, first)} without a check "
                          f"(line {m.node(first).get('line')}: `{m.code(_statement_of(m, first))}`)")


def _shown(m, root):
    return {"condition": m.code(root), "line": m.node(root).get("line")}


def _output_tests(m, call, term, after):
    """Conditions after the call that test the written value: (branch point, condition root).

    The value must be tested outside the call that writes it: in `if (!get(&n))` the condition
    holds `&n` but tests only the return value. A loop condition such as `i < n` uses n as a
    bound; it doesn't validate it."""
    inside_call, found = set(m.descendants(call)), []
    for point, root in all_branch_points(m):
        if point not in after or _is_loop_condition(m, root):
            continue
        if term in tested_terms(m, point) and not inside_call & set(m.descendants(point)):
            found.append((point, root))
    return found


def _rejects(m, point, root, term, failure):
    """Is the failure impossible on one side of this test?"""
    v = values.of(m)
    for truth in (True, False):
        for fact in v.facts_of(point, truth):
            if v.text(fact.left) != term:
                continue
            if v._rules_out(fact, failure):
                return True
            if failure.number is not None and not values._empty(values.ANYTHING, failure) and \
                    values._empty(v._narrow(values.ANYTHING, [fact], 0), failure):
                return True
    return False


def _result_protects(m, call, use, index):
    """Does a test of the call's own return value decide whether this use runs? For the scanf
    family the count must cover the value: `sscanf(s, "%d %d", &a, &b) != 1` leaves b unset."""
    parent, _ = m.value_parent(call)
    tested = set(m.descendants(call)) & {call}
    if parent is not None and m.node(parent).get("name") == ASSIGNMENT:
        lhs = m.arguments(parent)[0]
        tested |= set(_flow(m, lhs, m.node(lhs).get("name") or norm(m.code(lhs))))
        tested.add(parent)
    v, target = values.of(m), m.cfg_node(use)
    for point, root in all_branch_points(m):
        if not tested & set(m.descendants(point)) or not guards(m, point, target):
            continue
        if "scanf" not in (m.node(call).get("name") or "").lower():
            return True
        live = [s for s in m.succ[point] if _reaches(m, s, target, avoid=point)]
        needed = values.Failure("<", index - _format_index(m, call))
        facts = v.facts_of(point, live[0] == v.truth_edge(point, root))
        if any(values._empty(v._narrow(values.ANYTHING, [f], 0), needed) for f in facts):
            return True
    return False


def _format_index(m, call):
    return next((i for i, a in enumerate(m.arguments(call))
                 if m.node(a)["label"] == "LITERAL" and m.code(a).startswith('"')), 1)


def result_is_tested(m, call):
    """Does the caller look at the result: in a condition, or by handing it to its own caller?"""
    root = directly_in_condition(m, call)
    if root is not None:
        return True
    parent, child = m.value_parent(call)
    if parent is None:
        return False
    if m.node(parent)["label"] == "RETURN":
        return True
    if m.node(parent).get("name") != ASSIGNMENT or m.arguments(parent)[1] != child:
        return False
    lhs = m.arguments(parent)[0]
    var = m.node(lhs).get("name") if m.node(lhs)["label"] == "IDENTIFIER" else norm(m.code(lhs))
    uses = _flow(m, lhs, var) or _later_uses(m, parent, var)
    return any(m.enclosing_condition(u) is not None or m.node(u)["label"] == "RETURN"
               or any(m.node(a)["label"] == "RETURN" for a in m.ancestors(u)) for u in uses)


RISKY_USES = {"an index", "a size or argument", "a loop bound", "arithmetic"}
ARITHMETIC = {"<operator>.addition", "<operator>.subtraction", "<operator>.multiplication",
              "<operator>.division", "<operator>.shiftLeft", "<operator>.assignmentPlus",
              "<operator>.assignmentMinus", "<operator>.assignmentMultiplication"}
INDEXING = {"<operator>.indexAccess", "<operator>.indirectIndexAccess"}
DEREFERENCES = INDEXING | {"<operator>.indirection", "<operator>.indirectFieldAccess"}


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


def _passed_to_checking_callee(m, use, lookup, want):
    """If the use is an argument of a call to a function that rejects the same values itself,
    return a description of that check."""
    child, parent = use, m.parent.get(use)
    while parent is not None and m.is_transparent(parent):
        child, parent = parent, m.parent.get(parent)
    if parent is None or m.node(parent)["label"] != "CALL" or m.is_operator(parent):
        return None
    name = m.node(parent).get("name")
    callee = lookup(name) if lookup else None
    index = m.node(child).get("arg_index", 0) - 1
    if callee is None or index < 0 or want is None:
        return None
    found = callee_checks(callee, index, [want], lookup)
    if found is None or found["strength"] != "same" and not result_is_tested(m, parent):
        return None
    return f"{name} checks it (`{found['condition']}`, {found['file']}:{found['line']})"


# ---------------------------------------------------------------- type II

CALLEE_DEPTH = 4


def callee_checks(callee, index, requirements, lookup=None, depth=CALLEE_DEPTH):
    """Callee summary: does the callee reject what the fix rejects, on its parameter at index,
    before using it? An unrelated check of the parameter doesn't count.

    Returns the condition with its strength, or None. "same": the failing values are shown to be
    impossible at every use. "direction": the callee gives up on too large (or too small) values
    too, but at its own limit, so its caller has to look at the result. A callee that only hands
    the parameter on (`consume(a, n) { return filter_consume(a->f, n); }`) is followed.
    """
    name = next((p["name"] for p in callee.parameters if p.get("index") == index + 1), None)
    if name is None or not requirements or \
            any(r.kind != "value" for r in requirements):
        return None  # a parameter can't show that its value was cut down before the call
    v = values.of(callee, lookup)
    uses = [n for n, node in callee.nodes.items()
            if node["label"] == "IDENTIFIER" and node.get("name") == name
            and callee.enclosing_condition(n) is None and (n in callee.succ or n in callee.pred)
            and not _only_reported(callee, n)]
    if not uses:
        return None
    result = None
    for use in uses:
        found = _use_protected(callee, v, use, requirements)
        if found is None:
            found = _handed_on(callee, use, requirements, lookup, depth)
        if found is None:
            return None
        if result is None or found["strength"] == "direction":
            result = found
    return result


def _only_reported(m, use):
    return any(m.node(a)["label"] == "CALL" and not m.is_operator(a)
               and csyntax.is_reporting(m.node(a).get("name")) for a in m.ancestors(use))


def _use_protected(callee, v, use, requirements):
    at, strength, limit = callee.cfg_node(use), "same", None
    for requirement in requirements:
        failure = requirement.failure(callee, use)
        if failure is not None and v.excluded(use, at, failure):
            continue
        # A limit on one factor (`w > 9`) is none on the product the fix limits (`w * h > size`).
        if requirement.operator not in ("<", "<=", ">", ">=") or requirement.product:
            return None
        limit = _rejected_somewhere(callee, v, use, at, requirement)
        if limit is None:
            return None
        strength = "direction"
    point = next(((p, root) for p, root in all_branch_points(callee)
                  if callee.node(use).get("name") in {callee.node(d).get("name")
                                                      for d in callee.descendants(p)}
                  and guards(callee, p, at)), None)
    if point is None:
        return None  # shown by the type alone; that is about the value, not a check
    return {**_shown(callee, limit or point[1]), "function": callee.name, "file": callee.file,
            "strength": strength}


def _rejected_somewhere(callee, v, use, at, requirement):
    """The condition of a check with the fix's direction at some limit, outside loop conditions. A
    limit no real size reaches (`n > SSIZE_MAX`) only keeps the value inside its type."""
    region, writes = v._region(at, {v.text(use)})
    for write in writes:
        for f in v.facts(use, at, write, region):
            if v.text(f.left) != v.text(use) or f.operator in ("==", "!=") or f.right == 0 \
                    or requirement.operator not in RULES_OUT[f.operator] \
                    or _in_loop_condition(callee, f.node):
                continue
            low, high = v.range(f.right, at)
            if low != high or abs(low) < 2 ** 31 - 1:
                found = callee.enclosing_condition(f.node)
                return found[1] if found else f.node
    return None


def _in_loop_condition(m, node):
    found = m.enclosing_condition(node)
    return found is not None and _is_loop_condition(m, found[1])


def _handed_on(callee, use, requirements, lookup, depth):
    """The check of the function the parameter is passed on to, unchanged."""
    child, parent = use, callee.parent.get(use)
    while parent is not None and callee.is_transparent(parent):
        child, parent = parent, callee.parent.get(parent)
    if lookup is None or depth <= 1 or parent is None or \
            callee.node(parent)["label"] != "CALL" or callee.is_operator(parent):
        return None
    args = callee.arguments(parent)
    targets = getattr(lookup, "all", lambda n: [lookup(n)])(callee.node(parent).get("name"))
    if child not in args or not targets or None in targets:
        return None
    result = None
    for target in targets:  # a function pointer: every function it may hold has to check
        if target.name == callee.name:
            return None
        found = callee_checks(target, args.index(child), requirements, lookup, depth - 1)
        if found is None:
            return None
        if found["strength"] == "direction" and not result_is_tested(callee, parent):
            return None
        if result is None or found["strength"] == "direction":
            result = found
    return result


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


SHAPE_NAMES = {"*": "<operator>.multiplication", "+": "<operator>.addition",
               "-": "<operator>.subtraction", "<<": "<operator>.shiftLeft"}
# functions that write as many bytes as they are told: (destination, size)
SIZED_WRITES = {"memset": (0, 2), "memcpy": (0, 2), "memmove": (0, 2), "strncpy": (0, 2),
                "snprintf": (0, 1), "vsnprintf": (0, 1)}


def _checked_parts(m, arg, wanted):
    """The values inside an argument the fix would check: `n - 1` -> n, `w * h * 4` -> w, h."""
    parts = []
    for shape in wanted:
        for d in m.descendants(arg):
            if m.node(d).get("name") != SHAPE_NAMES[shape] or \
                    m.node(m.parent.get(d, d)).get("name") == SHAPE_NAMES[shape] and d != arg:
                continue
            operands, stack = [], [d]
            while stack:
                x = stack.pop()
                if m.node(m.strip(x)).get("name") == SHAPE_NAMES[shape]:
                    args = m.arguments(m.strip(x))
                    stack.extend(args if shape in "*+" else args[:1])
                else:
                    operands.append(x)
            parts += [o for o in operands if not m.is_constant(o)]
    return parts


def _guard_is_enough(m, call, arg, critical, requirements, v):
    """Is every failure the fix rejects shown to be impossible for this argument?"""
    if not requirements:
        return False
    return all(_requirement_met(m, call, arg, set(critical.get("shape", [])), r, v)
               for r in requirements)


def _requirement_met(m, call, arg, wanted, requirement, v):
    target = m.cfg_node(call)
    if requirement.kind == "fits":
        return v.fits_size(arg, target)
    parts = _checked_parts(m, arg, wanted)
    if requirement.kind == "predicate":
        return _same_helper_guards(m, call, parts or [arg], requirement, v)
    failure = requirement.failure(m, call)
    if failure is None:
        return False
    if v.excluded(arg, target, failure):
        return True
    if requirement.product:
        return v.product_excluded(arg, target, failure)
    # A limit on each factor of a product is no limit on the product.
    if not parts or "*" in wanted and requirement.operator in (">", ">="):
        return False
    return all(v.excluded(p, target, failure) for p in parts)


def _same_helper_guards(m, call, parts, requirement, v):
    """`if (overflows(w, 4)) return;`: the helper the fix used, on a value of this argument."""
    target = m.cfg_node(call)
    texts = {v.text(p) for p in parts}
    for point, root in all_branch_points(m):
        for d in m.descendants(root):
            if m.node(d)["label"] == "CALL" and m.node(d).get("name") in requirement.names | {
                    requirement.text} and texts & {v.text(a) for a in m.arguments(d)} \
                    and guards(m, point, target):
                return True
    return False


def _fits_destination(m, call, index, arg, v):
    """`char buf[64]; memset(buf, 0, MIN(n, sizeof(buf)))`: the size stays within the buffer."""
    place = SIZED_WRITES.get(m.node(call).get("name"))
    if place is None or place[1] != index:
        return False
    destination = m.strip(m.arguments(call)[place[0]])
    if m.node(destination)["label"] != "IDENTIFIER":
        return False
    declared = m.node(destination).get("type") or ""
    size = type_size(declared) if declared.endswith("]") else None
    low, high = v.range(arg, m.cfg_node(call))
    return size is not None and low >= 0 and high <= size


def check_arguments(m, call, pattern, callee=None, lookup=None):
    """Are the arguments the fix checks protected by a sufficient check before this call?"""
    args = m.arguments(call)
    results = []
    for critical in pattern["critical_args"]:
        index = critical["index"]
        if index >= len(args):
            return Verdict("skip", "arity-mismatch", detail=f"call has {len(args)} arguments")
        results.append(_check_argument(m, call, args[index], pattern, critical, callee, lookup))
    statuses = {r["status"] for r in results}
    if statuses <= {"constant", "other-shape"}:
        status = "constant" if statuses == {"constant"} else "other-shape"
        return Verdict("skip", status, arguments=results,
                       detail="the checked arguments are constants" if status == "constant"
                       else "the arguments don't have the arithmetic the fix guarded")
    reasons = [r["handled_by"] for r in results if "handled_by" in r]
    if "unguarded" in statuses:
        missing = [r for r in results if r["status"] == "unguarded"]
        return Verdict("finding", "missing-guard", arguments=results, guard_status="none",
                       detail="no check before the call on " + ", ".join(f"`{e['code']}`" for e in missing))
    if "unproven" in statuses:
        unproven = next(r for r in results if r["status"] == "unproven")
        return Verdict("weak", "guard-unproven", arguments=results, guard_status="unknown",
                       detail=f"`{unproven['guard']['condition']}` checks `{unproven['code']}`, but is "
                              "not shown to reject everything the fix rejects"
                              + (" (possible values: {} to {})".format(*unproven["possible"])
                                 if "possible" in unproven else ""))
    if "limited" in statuses:
        return Verdict("weak", "limited", arguments=results, guard_status="unknown",
                       detail="the rule is about a value without any limit; this one has a limit, "
                              "which is not compared with the fix's")
    if "callee" in statuses:
        return Verdict("skip", "callee-checks", arguments=results, guard_status="sufficient",
                       handled_by=reasons[0], detail=reasons[0])
    if "guarded" in statuses:
        return Verdict("ok", "guarded", arguments=results, guard_status="sufficient",
                       **({"handled_by": reasons[0]} if reasons else {}))
    return Verdict("ok", "safe-value", arguments=results, guard_status="none",
                   handled_by=reasons[0], detail=reasons[0])


def _check_size(m, call, arg, fix, v):
    """A rule about how a size is computed: does this size have the mistake the fix corrected?"""
    names = {v.text(n) for n, x in m.nodes.items() if x["label"] == "IDENTIFIER"} | {
        norm(m.code(n)) for n, x in m.nodes.items() if x.get("name") in TERM_OPERATORS}
    found = {fix.compare(m.code(s), names) for s in _computed_from(m, arg, m.cfg_node(call), v)}
    if "old" in found:
        return {"status": "unguarded"}
    return {"status": "guarded"} if "new" in found else {"status": "other-shape"}


def _computed_from(m, arg, target, v):
    """The argument, and for a variable the expressions it was assigned from."""
    sources, place = [arg], v.inner(arg)
    if m.node(place)["label"] == "IDENTIFIER":
        for write in v._region(target, v.places(place))[1]:
            args = m.arguments(write) if write is not values.ENTRY else []
            if len(args) == 2 and m.node(write).get("name") == ASSIGNMENT:
                sources.append(args[1])
    return sources


def _check_widened(m, call, arg, v):
    """A rule about a product computed in a narrow type: can this one wrap before it is used?"""
    target, seen = m.cfg_node(call), False
    for source in _computed_from(m, arg, target, v):
        for d in m.descendants(source):
            args = m.arguments(d)
            if m.node(d).get("name") != SHAPE_NAMES["*"] or m.is_constant(d) or len(args) != 2:
                continue
            seen, kind = True, v.basic_type(d)
            if kind and values.BASE_TYPES[kind][0] <= 4 and v.may_wrap(d, target):
                return {"status": "unguarded"}
    if not seen:
        return {"status": "other-shape"}
    return {"status": "safe", "handled_by": "the product isn't shown to wrap in its type"}


def _has_limit(m, arg, target, v):
    """Is the value limited from above on every path, by whatever bound? A loop condition is none."""
    part = v.inner(arg)
    if m.node(part).get("name") == values.CONDITIONAL:
        return v.minimum_or_maximum(m.arguments(part)) == "min"
    region, writes = v._region(target, v.places(part))
    text = v.text(part)
    for write in writes:
        args = m.arguments(write) if write is not values.ENTRY else []
        copied = len(args) == 2 and m.node(write).get("name") == ASSIGNMENT and v.text(args[0]) == text
        if any(f.operator in ("<", "<=", "==") and f.right != 0 and not _in_loop_condition(m, f.node)
               for f in v.facts(part, target, write, region)):
            continue
        # the clamp itself: `if (n > room) n = room;`, or a smaller value than another one
        source = v.inner(args[1]) if copied else None
        if source is not None and (_is_bound_of(m, v, text, source) or (
                m.node(source).get("name") == values.CONDITIONAL
                and v.minimum_or_maximum(m.arguments(source)) == "min")):
            continue
        return False
    return bool(writes)


def _is_bound_of(m, v, text, source):
    """Does a condition of this function compare the value with what is assigned to it here?"""
    wanted = v.text(source)
    return m.constant_value(source) is not None or any(
        fact.right != 0 and v.text(fact.right) == wanted
        for point, _ in v._points.get(text, ()) for fact in v.facts_of(point, True)
        if v.text(fact.left) == text)


def _destination_has_size(m, call, index, arg, v):
    """`p = alloc(n + 1); memcpy(p, s, n)`: the destination was made for this size."""
    place = SIZED_WRITES.get(m.node(call).get("name"))
    if place is None or place[1] != index:
        return False
    target, destination = m.cfg_node(call), v.inner(m.arguments(call)[place[0]])
    offsets = set()
    if m.node(destination).get("name") == SHAPE_NAMES["+"]:  # `p + k`: made for k + n
        destination, *others = [v.inner(a) for a in m.arguments(destination)]
        offsets = {v.text(o) for o in others}
    if not v._is_place(destination):
        return False
    writes = v._region(target, v.places(destination))[1]
    sizes = {v.text(s) for s in _computed_from(m, arg, target, v)}
    return bool(writes) and all(
        write is not values.ENTRY and m.node(write).get("name") == ASSIGNMENT
        and any(sizes & _summands(m, v, a) and offsets <= _summands(m, v, a)
                for d in m.descendants(m.arguments(write)[-1])
                if m.node(d)["label"] == "CALL" and not m.is_operator(d) for a in m.arguments(d))
        for write in writes)


def _summands(m, v, nid):
    """`n + 1` -> {n + 1, n, 1}: a buffer of that size holds n. Also through a variable."""
    nid = v.inner(nid)
    found = {v.text(nid)}
    if m.node(nid).get("name") in (SHAPE_NAMES["+"], SHAPE_NAMES["*"]):
        for a in m.arguments(nid):
            found |= _summands(m, v, a)
    return found


def _check_argument(m, call, arg, pattern, critical, callee, lookup):
    index, target = critical["index"], m.cfg_node(call)
    entry = {"index": index, "code": m.code(arg)}
    fix = rules.size_fix(pattern)
    if fix is not None and (fix.fixed_number or not m.is_constant(arg)):
        return {**entry, **_check_size(m, call, arg, fix, values.of(m, lookup))}
    if m.is_constant(arg):
        return {**entry, "status": "constant"}
    wanted = set(critical.get("shape", []))
    if wanted and not wanted & arg_shape(m, arg) or \
            "*" in wanted and variable_factors(m, arg) < min(critical.get("factors", 1), 2):
        return {**entry, "status": "other-shape"}
    terms, from_parameter = argument_terms(m, arg)
    if from_parameter:
        entry["from_parameter"] = from_parameter
    guard = next((_shown(m, root) for point, root in all_branch_points(m)
                  if tested_terms(m, point) & terms and guards(m, point, target)), None)
    if guard:
        entry["guard"] = guard
    v = values.of(m, lookup)
    if (pattern.get("guard") or {}).get("kind") == "widened":
        return {**entry, **_check_widened(m, call, arg, v)}
    if _destination_has_size(m, call, index, arg, v):
        return {**entry, "status": "safe", "handled_by": "the destination was allocated with this size"}
    if rules.is_local_limit(pattern, critical, m.constants) and _has_limit(m, arg, target, v):
        return {**entry, "status": "limited"}
    requirements = rules.argument_requirements(pattern, critical, m.constants)
    if _guard_is_enough(m, call, arg, critical, requirements, v):
        if guard:
            return {**entry, "status": "guarded"}
        return {**entry, "status": "safe", "handled_by": _why_safe(m, arg, target, requirements, v)}
    same = _fix_repeated(m, target, pattern, critical)
    if same:
        return {**entry, "status": "guarded", "guard": same}
    if _fits_destination(m, call, index, arg, v):
        return {**entry, "status": "safe",
                "handled_by": "the size is never larger than the destination buffer"}
    inside = callee_checks(callee, index, requirements, lookup) if callee is not None else None
    if inside and (inside["strength"] == "same" or result_is_tested(m, call)):
        where = f"{callee.name} checks it" + (
            "" if inside["function"] == callee.name else f" in {inside['function']}")
        return {**entry, "status": "callee",
                "handled_by": f"{where}: `{inside['condition']}` ({inside['file']}:{inside['line']})"
                + ("" if inside["strength"] == "same" else ", and the caller tests the result")}
    if not guard:
        return {**entry, "status": "unguarded"}
    left = v.range(arg, target)
    if values.ANYTHING[0] < left[0] and left[1] < values.ANYTHING[1]:
        entry["possible"] = list(left)
    return {**entry, "status": "unproven"}


def _fix_repeated(m, target, pattern, critical):
    """An `if` around or before the call that is the fix's own condition."""
    inside = (pattern.get("guard") or {}).get("kind") == "enclosing"
    for root, ctrl in m.condition_of.items():
        points = branch_points(m, root)
        if m.node(ctrl).get("control") != "IF" or not points or \
                not m.dominates(min(points, key=lambda p: m.dominators().depth.get(p, -1)), target) or \
                not rules.same_check(pattern, critical, m.code(root)):
            continue
        in_body = any(a == ctrl for a in m.ancestors(target))
        last = max(points, key=lambda p: m.dominators().depth.get(p, -1))
        taken = values.of(m).truth_edge(last, root)
        if in_body == inside and (inside or not _reaches(m, taken, target, avoid=last)):
            return _shown(m, root)
    return None


def _why_safe(m, arg, target, requirements, v):
    if any(r.kind == "fits" for r in requirements):
        return "the value's type fits the parameter and nothing cut it down before"
    if all(r.number is not None and v.in_range(arg, target, values.Failure(r.operator, r.number))
           for r in requirements):
        low, high = v.range(arg, target)
        return f"the value can only be {low} to {high}"
    return "an equal value is checked before"


def check(m, call, pattern, callee=None, lookup=None):
    """Check one call site. callee is the callee's own graph if the project defines it;
    lookup(name) gives the graph of other functions the project defines, if exported."""
    if pattern["type"] == "II":
        return check_arguments(m, call, pattern, callee, lookup)
    if pattern["check"]["value"]["kind"] == "output":
        return check_output(m, call, pattern, lookup)
    return check_return(m, call, pattern, lookup)
