"""Compare two versions of a size expression: did the fix make it larger or smaller?

`f(n)` -> `f(n + 1)` and `f(n)` -> `f(MAX(n, m))` never give a smaller value, so the fix says the
old size was too small. The expressions are evaluated with sample values for everything in them
that isn't arithmetic; if the samples don't agree, nothing is claimed.
"""

import random
import re

from . import csyntax as cs
from .constants import evaluate, type_size

SAMPLES = 40
MINMAX_RE = re.compile(r"(?:^|_|k)(min|max)(?:imum)?s?$", re.I)


def minmax(node):
    """"min" or "max" if the node is a call of such a helper (MIN, opj_uint_max, MagickMin)."""
    if node.type != "call_expression" or len(cs.argument_nodes(node)) != 2:
        return None
    match = MINMAX_RE.search(cs.callee_name(node))
    return match[1].lower() if match else None


LIMIT_RE = re.compile(r"^\w*(Max|MAX)\w*$")


class Unknown(Exception):
    """The expression has arithmetic that isn't modelled."""


def value(node, sample, known=None):
    """The value of an expression; sample(text) gives the value of a variable or call, known the
    values of the variables that are defined by other expressions."""
    node = cs.strip(node)
    if known and cs.bare(node) in known:
        return known[cs.bare(node)]
    if node.type == "number_literal":
        number = evaluate(cs.text(node).removesuffix(".0"))
        if number is None:
            raise Unknown(cs.text(node))
        return number
    if node.type == "sizeof_expression":
        return type_size(cs.text(node)[len("sizeof"):].strip(" ()")) or sample(cs.bare(node), 8)
    if minmax(node):
        pick = min if minmax(node) == "min" else max
        return pick(value(a, sample, known) for a in cs.argument_nodes(node))
    if node.type == "binary_expression":
        left, right = (value(node.child_by_field_name(f), sample, known) for f in ("left", "right"))
        op = cs.text(node.child_by_field_name("operator"))
        if op == "/" and right > 0:
            return left // right
        operations = {"+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right,
                      "<<": lambda: left << min(right, 64)}
        if op not in operations:
            raise Unknown(op)
        return operations[op]()
    if node.type == "conditional_expression":
        raise Unknown("?:")
    return sample(cs.bare(node), 2000)


def definitions(expression, code, other):
    """[(variable, its value)] for the variables in an expression that only this version of the code
    has, innermost first: `rows` in `alloc(rows)` after `rows = MAX(n, m);`. The last value counts,
    and the ones before it that it builds on, as in `rows = MAX(rows, m)`."""
    found, names = [], [cs.bare(n) for n, _ in cs.operands(expression)]
    while names:
        name = names.pop(0)
        if name not in code.locals or name in other.locals or name in {n for n, _ in found}:
            continue
        values = [a.value for a in code.assignments if a.target == name and a.value is not None
                  and not a.update and a.node.end_byte <= expression.start_byte]
        first = next((i for i in reversed(range(len(values)))
                      if name not in {cs.bare(n) for n, _ in cs.operands(values[i])}), 0)
        values = values[first:]
        found = [(name, v) for v in values] + found
        names += [cs.bare(n) for v in values for n, _ in cs.operands(v)]
    return found


def direction(old, new, old_definitions=(), new_definitions=()):
    """"<" if the old size is never larger than the new one and sometimes smaller (it was too
    small), ">" for the opposite, None if it depends or can't be told."""
    if cs.strip(new).type == "call_expression" and not minmax(cs.strip(new)):
        return None  # the result of a call is not computed here
    seen = set()
    for seed in range(SAMPLES):
        rng, values = random.Random(seed), {}
        # Half of the samples are small, where a missing `+ 1` or a rounding matters most.
        small = seed % 2

        def sample(name, limit, rng=rng, values=values, small=small):
            if LIMIT_RE.search(name):  # `MaxColors`: as large as the value can get
                return 10 * 2000
            if name not in values:
                values[name] = rng.randint(1, min(limit, 8) if small else limit)
            return values[name]

        try:
            a, b = _final(old, old_definitions, sample), _final(new, new_definitions, sample)
        except Unknown:
            return None
        seen.add((a > b) - (a < b))
    helpers = _helpers(new, new_definitions) - _helpers(old, old_definitions)
    if len(seen - {0}) == 2 and len(helpers) == 1:  # other names, but a new MAX(...) says why
        return {"max": "<", "min": ">"}[helpers.pop()]
    if seen <= {0, -1} and -1 in seen:
        return "<"
    if seen <= {0, 1} and 1 in seen:
        return ">"
    return None


def _helpers(expression, definitions):
    return {minmax(n) for e in (expression, *(d for _, d in definitions)) for n in cs.walk(e)} - {None}


def _final(expression, definitions, sample):
    known = {}
    for name, node in definitions:
        known[name] = value(node, sample, known)
    return value(expression, sample, known)


WIDE_RE = re.compile(r"64|size_t|size_?type|off_t|count_t|long|offset", re.I)


def widened(old, new):
    """Did the fix only add a cast to a wide type inside a multiplication, so that it can't wrap in
    a narrow type? `4 * n` -> `4 * (int64_t) n`."""
    if cs.bare(old) != cs.bare(new) or "*" not in cs.arg_shape(new):
        return False
    return _wide_factors(new) > _wide_factors(old)


def _wide_factors(expression):
    casts = [n for n in cs.walk(expression) if n.type == "cast_expression"
             and WIDE_RE.search(cs.text(n.child_by_field_name("type")))]
    return sum(1 for n in casts if n.parent.type == "binary_expression"
               and cs.text(n.parent.child_by_field_name("operator")) == "*")
