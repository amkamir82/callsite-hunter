"""What a learned pattern rejects, as simple comparisons the matcher can test.

New patterns say it themselves: `guard.requires` (type II), and `check.operator` with
`check.polarity` (type I), always as the failure case with the checked value on the left. Older
patterns only keep the condition's source text, so it is read from there. A condition that is no
list of simple comparisons gives no requirement; then no guard can be shown to be enough.
"""

import re
from functools import lru_cache

from . import csyntax as cs
from .values import NEGATED, SWAPPED, Failure, number

COMPARISONS = set(SWAPPED)


class Requirement:
    """One comparison of the fix. kind says how a site is compared with it:
      value      `n > MAX` fails (operator, and number or text of the bound)
      argument   `n > f's argument i` fails
      fits       `n != (size_t) n` fails: the value doesn't fit the parameter's type
      predicate  `overflows(n, 4)` fails: only the same helper shows the same thing
    product: the fix limits a product the checked value is a factor of."""

    def __init__(self, kind, operator=None, number=None, text="", index=None, product=False):
        self.kind, self.operator, self.number, self.text = kind, operator, number, text
        self.index, self.product = index, product
        self.names = set(re.findall(r"[A-Za-z_]\w*(?=\()", text))

    def __repr__(self):
        return f"Requirement({self.kind} {self.operator} {self.text or self.number})"

    def failure(self, m, call):
        """The requirement at one call site, for values.excluded."""
        if self.number is not None:
            return Failure(self.operator, self.number)
        if self.kind == "argument":
            args = m.arguments(call)
            if self.index is None or self.index >= len(args):
                return None
            return Failure(self.operator, m.constant_value(args[self.index]),
                           lambda v, other: v.text(other) == v.text(args[self.index]))
        return Failure(self.operator, None, self.same_bound)

    def same_bound(self, values, other):
        """The bound of the fix at another site: the same function (`GetSize(img)`) or, for a
        named limit, the same name. Variables of the fixed function mean nothing elsewhere."""
        text = values.text(other)
        if self.names:
            return bool(self.names & set(re.findall(r"[A-Za-z_]\w*(?=\()", text)))
        return is_name_of_limit(self.text) and cs.norm(self.text) in text


def is_name_of_limit(text):
    """`MAX_SIZE`, `MaxPixels`, `gdMaxColors`: a constant whose value we don't know."""
    return re.fullmatch(r"[A-Z][A-Z0-9_]+|\w*M(ax|in)[A-Z]\w*", cs.norm(text or "")) is not None


# Fixes that change a size instead of testing it: their "condition" is the new expression.
SIZE_FIXES = {"size", "widened"}


def argument_requirements(pattern, critical, constants=None):
    """Requirements on one critical argument of a type II pattern; [] when unknown."""
    guard = pattern.get("guard") or {}
    if guard.get("requires"):
        return [_from_field(r, constants) for r in guard["requires"]
                if r.get("index") == critical["index"]]
    condition = guard.get("condition")
    if not condition or guard.get("kind") in SIZE_FIXES:
        return []
    failing = guard.get("kind") != "enclosing"  # `if (n < 0) return;` or `if (n >= 0) f(n);`
    found = []
    for node in _alternatives(_parse_condition(condition), failing):
        about = [t for t in critical.get("checked", []) if _mentions(node, t)]
        if not about:
            continue
        requirement = _requirement(node, failing, about, constants)
        if requirement is None:
            return []
        found.append(requirement)
    return found


class SizeFix:
    """A fix that corrects how a size is computed: `3 * n` -> `4 * n`. Another call makes the same
    mistake only if it computes its size the old way, with other variables at most. An old size
    that is just a variable, or a count times a sizeof, looks like most sizes there are; then the
    fix must fit the other function word for word."""

    def __init__(self, guard):
        self.old, self.new = (_expression(guard.get(k) or "") for k in ("replaces", "condition"))
        self.added = _variables(self.new) - _variables(self.old)
        self.telling = _is_telling(self.old)
        self.computed = bool(_variables(self.old)) and bool(cs.ARITHMETIC & set(cs.arg_shape(self.old)))
        self.fixed_number = not _variables(self.old) and not _variables(self.new) \
            and "sizeof" not in cs.text(self.old)

    def compare(self, code, names):
        """"old" or "new": which version of the size this code has, None for neither. names are the
        variables and fields of the function it is in."""
        here = _expression(code)
        if here is None or self.old is None or self.new is None:
            return None
        if self.telling:
            for version, wanted in (("new", self.new), ("old", self.old)):
                if _skeleton(here) == _skeleton(wanted):
                    return version
            return None
        if _skeleton(here, rename=False) == _skeleton(self.new, rename=False):
            return "new"
        if _skeleton(here, rename=False) == _skeleton(self.old, rename=False) and (
                self.fixed_number or self.computed and not self.added
                or self.added and self.added <= names):
            return "old"
        return None


def size_fix(pattern):
    guard = pattern.get("guard") or {}
    return SizeFix(guard) if guard.get("kind") == "size" and guard.get("replaces") else None


@lru_cache(maxsize=4096)
def _expression(text):
    root = cs.parse("void f(void) { x = " + text + "; }")
    node = next((n for n in cs.walk(root) if n.type == "assignment_expression"), None)
    return None if node is None or root.has_error else node.child_by_field_name("right")


PLACES = ("identifier", "field_expression", "subscript_expression", "pointer_expression")


def _is_variable(node):
    return node.type in PLACES and not re.fullmatch(r"_*[A-Z][A-Z0-9_]*", cs.text(node)) \
        and not is_name_of_limit(cs.text(node))


def _variables(node):
    """The variables of an expression; function names and what is inside sizeof don't count."""
    node = _bare(node)
    if node is None or node.type == "sizeof_expression":
        return set()
    if _is_variable(node):
        return {cs.norm(cs.text(node))}
    children = cs.argument_nodes(node) if node.type == "call_expression" else node.named_children
    return {name for child in children for name in _variables(child)}


def _is_telling(node):
    """Does the expression have a number or a call that sets it apart from other sizes? The 1 of
    `n + 1` doesn't."""
    if node is None or not _variables(node):
        return False
    return any(n.type == "number_literal" and number(cs.text(n)) != 1
               or n.type == "call_expression" and not cs.is_cast_call(n)
               or n.type == "identifier" and is_name_of_limit(cs.text(n))
               for n in cs.walk(node) if not _inside_sizeof(n))


def _inside_sizeof(node):
    while node is not None:
        if node.type == "sizeof_expression":
            return True
        node = node.parent
    return False


def _skeleton(node, rename=True):
    """The expression as text without casts, in a fixed order, with its variables numbered."""
    def shape(node, name):
        node = _bare(node)
        if node is None:
            return "?"
        if node.type == "sizeof_expression":
            return "sizeof" if rename else cs.norm(cs.text(node))
        if _is_variable(node):
            return name(cs.norm(cs.text(node)))
        if node.type == "number_literal":
            value = number(cs.text(node))
            return cs.text(node) if value is None else str(value)
        if node.type == "call_expression":
            return f"{cs.callee_name(node)}({','.join(shape(a, name) for a in cs.argument_nodes(node))})"
        if node.type == "binary_expression":
            op = _operator(node)
            parts = [shape(p, name) for p in _terms_of(node, op)]
            return "(" + op.join(sorted(parts) if op in ("*", "+") else parts) + ")"
        return cs.norm(cs.text(node))

    return shape(node, (lambda text: "$") if rename else (lambda text: text))


def _terms_of(node, op):
    sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
    if op not in ("*", "+"):
        return sides
    return [t for side in sides
            for t in (_terms_of(side, op) if side is not None and _operator(side) == op else [side])]


def is_local_limit(pattern, critical, constants=None):
    """Is the rule a clamp (`if (n > room) n = room;`) at a limit that only the fixed function
    has? What it teaches elsewhere is that the value needs some limit."""
    if (pattern.get("guard") or {}).get("kind") != "clamp":
        return False
    return all(r.number is None and not r.names and not is_name_of_limit(r.text)
               for r in argument_requirements(pattern, critical, constants))


def same_check(pattern, critical, condition):
    """Does this condition contain the fix's own test of the argument, word for word? Sites near
    the fixed one often have it, also when it is too complex for a list of comparisons."""
    guard = pattern.get("guard") or {}
    if guard.get("kind") in SIZE_FIXES:
        return False
    failing = guard.get("kind") != "enclosing"

    def parts(text):
        return [n for n in _alternatives(_parse_condition(text), failing)]

    wanted = {_plain(n) for n in parts(guard.get("condition") or "")
              if any(_mentions(n, t) for t in critical.get("checked", []))}
    return bool(wanted) and wanted <= {_plain(n) for n in parts(condition)}


def _plain(node):
    """Text without spaces and casts."""
    return re.sub(r"\((?:unsigned|signed|long|int|size_t|ssize_t|[A-Z]\w*|\w+_t|\s)+\)(?=[\w(*])", "",
                  cs.text(node)).replace(" ", "").replace("\n", "").replace("\t", "")


def _from_field(entry, constants):
    bound = entry.get("bound") or {}
    if bound.get("kind") == "argument":
        return Requirement("argument", entry["operator"], index=bound.get("index"),
                           text=bound.get("text") or "")
    return Requirement("value", entry["operator"], number(bound.get("text"), constants),
                       bound.get("text") or "")


@lru_cache(maxsize=4096)
def _parse_condition(text):
    text = text.strip()
    text += ")" * (text.count("(") - text.count(")"))
    root = cs.parse("void f(void) { if (" + text + ") x(); }")
    return next((c for c, _ in cs.conditions(root)), None)


def _bare(node):
    """The expression without parentheses and casts (`(T) (n)` can parse as a call of T)."""
    while node is not None:
        if node.type == "call_expression" and cs.is_cast_call(node):
            args = node.child_by_field_name("arguments").named_children
            node = args[0] if len(args) == 1 else None
        elif node.type in ("parenthesized_expression", "cast_expression"):
            node = node.child_by_field_name("value") or \
                next((c for c in node.named_children if c.type != "comment"), None)
        else:
            break
    return node


def _operator(node):
    if node.type not in ("binary_expression", "unary_expression"):
        return None
    return cs.text(node.child_by_field_name("operator"))


def _alternatives(node, failing):
    """Conditions of which each alone means failure: the parts of `a || b` when the condition
    being true is the failure, the parts of `a && b` when it being true is the success."""
    node = _bare(node)
    if node is None:
        return []
    if _operator(node) == ("||" if failing else "&&"):
        return _alternatives(node.child_by_field_name("left"), failing) + \
            _alternatives(node.child_by_field_name("right"), failing)
    return [node]


def _mentions(node, term):
    return any(cs.norm(cs.text(n)) == term for n in cs.walk(node))


def _requirement(node, failing, about, constants):
    op = _operator(node)
    if op in ("&&", "||"):
        # `size != 0 && size > MAX`: only the part about a limit counts, if it is the only one
        parts = [p for p in _alternatives(node, op == "||")
                 if any(_mentions(p, t) for t in about) and not _trivial(p, constants)]
        return _requirement(parts[0], failing, about, constants) if len(parts) == 1 else None
    if op == "!":
        inner = _bare(node.child_by_field_name("argument"))
        if inner is not None and _operator(inner) is None and cs.norm(cs.text(inner)) in about:
            return Requirement("value", "==" if failing else "!=", 0, "0")
        return None
    if op in COMPARISONS:
        left, right = (_bare(node.child_by_field_name(s)) for s in ("left", "right"))
        if not any(_mentions(left, t) for t in about):
            left, right, op = right, left, SWAPPED[op]
        if not failing:
            op = NEGATED[op]
        if op == "!=" and cs.norm(cs.text(left)) == cs.norm(cs.text(right)):
            return Requirement("fits")
        product = _operator(left) == "*"
        if not product and cs.norm(cs.text(left)) not in about:
            return None  # `n - 4 < p`: not about the value alone
        text = cs.text(right)
        return Requirement("value", op, number(text, constants), text, product=product)
    if node.type == "call_expression":
        return Requirement("predicate", text=cs.callee_name(node)) if failing else None
    if cs.norm(cs.text(node)) in about:
        return Requirement("value", "!=" if failing else "==", 0, "0")
    return None


def _trivial(node, constants):
    """`n != 0` beside the real test only says when that test applies."""
    if _operator(node) != "!=":
        return False
    return number(cs.text(node.child_by_field_name("right")), constants) == 0


def result_requirement(pattern, constants=None):
    """What a type I pattern rejects about the returned or written value, or None."""
    check = pattern["check"]
    bound = check.get("compared_to") or {}
    op = check.get("operator")
    if op in ("truth", "!") or (op is None and not bound):
        return None
    if op not in COMPARISONS:
        return None
    if "polarity" not in check:
        op = _failure_operator(check, op, bound, constants)
    if bound.get("kind") == "argument":
        return Requirement("argument", op, index=bound["index"], text=bound.get("text") or "")
    text = bound.get("text") or ""
    return Requirement("value", op, number(text, constants), text)


def is_own_limit(requirement):
    """Does the fix limit this one value (`colors > size_of(f)`, `offset < 712`), rather than test
    the result for an error (`== NULL`, `< 0`, `!= count`)? The callee is then a plain reader, and
    its other results have other limits, or need none."""
    return (requirement is not None and requirement.kind == "value"
            and requirement.operator in ("<", "<=", ">", ">=")
            and (requirement.number is None or abs(requirement.number) > 1))


def _failure_operator(check, op, bound, constants):
    """Older patterns keep the operator as written, so the value may have been on the right, and
    the condition may have tested for success (`if (f(x) == 2) { use }`)."""
    text = cs.norm(bound.get("text") or "")
    condition = _parse_condition(check.get("condition") or "")
    if condition is not None and op not in ("==", "!="):
        for node in cs.walk(condition):
            if _operator(node) == op and \
                    cs.norm(cs.text(node.child_by_field_name("left"))) == text:
                op = SWAPPED[op]
                break
    if op == "!=" and "NULL" in text:
        return "=="  # `if (p != NULL) { use }`: nothing goes wrong when p is set
    failure = check.get("on_failure") or {}
    if failure.get("exit") is None and not failure.get("calls"):
        value = number(bound.get("text"), constants)
        if (op == "==" and value not in (None, 0)) or (op == "!=" and value == 0):
            op = NEGATED[op]
    return op
