"""What values can an expression have at a point of a function? Used to decide whether a guard
is enough, not only whether there is one.

Three sources are combined, on the exported graph of one function (graph.py):
  types     `uint16_t n` is at most 65535
  origins   `n = 4 + p[0]` with `unsigned char *p` is at most 259
  facts     after `if (n > MAX) return;` n is at most MAX, until n is written again

Everything unknown gives a wide range, so "excluded" means shown, "not excluded" only means not
shown. Known limits: a call that receives a struct pointer is assumed not to change the fields we
look at, and comparisons of two variables are only followed for differences (`a - b`).
"""

import re
from collections import Counter
from contextlib import contextmanager

from . import csyntax as cs
from .constants import evaluate
from .graph import ADDRESS_OF, ASSIGNMENT, CAST, INDIRECTION, SIZEOF, norm

OP = "<operator>."
COMPARISONS = {OP + "equals": "==", OP + "notEquals": "!=", OP + "lessThan": "<",
               OP + "greaterThan": ">", OP + "lessEqualsThan": "<=", OP + "greaterEqualsThan": ">="}
SWAPPED = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
NEGATED = {"<": ">=", ">": "<=", "<=": ">", ">=": "<", "==": "!=", "!=": "=="}
# surviving comparison -> failures it rules out when both are about the same bound
RULES_OUT = {"<": {">", ">=", "=="}, "<=": {">"}, ">": {"<", "<=", "=="}, ">=": {"<"},
             "==": {"<", ">", "!="}, "!=": {"=="}}
NOT, AND, OR = OP + "logicalNot", OP + "logicalAnd", OP + "logicalOr"
CONDITIONAL = OP + "conditional"
ARITHMETIC = {OP + "addition": "+", OP + "subtraction": "-", OP + "multiplication": "*",
              OP + "division": "/", OP + "modulo": "%", OP + "shiftLeft": "<<",
              OP + "arithmeticShiftRight": ">>", OP + "logicalShiftRight": ">>", OP + "and": "&"}
COMPOUND = {OP + "assignmentPlus": "+", OP + "assignmentMinus": "-",
            OP + "assignmentMultiplication": "*", OP + "assignmentDivision": "/"}
STEPS = {OP + "postIncrement": 1, OP + "preIncrement": 1,
         OP + "postDecrement": -1, OP + "preDecrement": -1}
FIELDS = {OP + "fieldAccess": ".", OP + "indirectFieldAccess": "->"}
ELEMENTS = {OP + "indexAccess", OP + "indirectIndexAccess", INDIRECTION}
ANYTHING = (-(2 ** 63), 2 ** 64 - 1)
MAX_DEPTH = 6
MAX_STEPS = 4000  # work per question; past it the answer is "unknown", never "safe"

# ---------------------------------------------------------------- types

# (bytes, signed) on a 64-bit platform; `platform` types are as wide as size_t everywhere.
BASE_TYPES = {
    "bool": (1, False), "_Bool": (1, False), "char": (1, True), "signed char": (1, True),
    "unsigned char": (1, False), "short": (2, True), "unsigned short": (2, False),
    "int": (4, True), "unsigned int": (4, False), "unsigned": (4, False), "long": (8, True),
    "unsigned long": (8, False), "long long": (8, True), "unsigned long long": (8, False),
    "int8_t": (1, True), "uint8_t": (1, False), "int16_t": (2, True), "uint16_t": (2, False),
    "int32_t": (4, True), "uint32_t": (4, False), "int64_t": (8, True), "uint64_t": (8, False),
    "size_t": (8, False), "ssize_t": (8, True), "ptrdiff_t": (8, True)}
FIXED_WIDE = {"int64_t", "uint64_t", "long long", "unsigned long long"}
_QUALIFIERS = re.compile(r"\b(const|volatile|register|static|extern|inline|restrict)\b")
_REORDER = {"unsigned long int": "unsigned long", "long int": "long", "short int": "short",
            "unsigned short int": "unsigned short", "long long int": "long long",
            "long unsigned int": "unsigned long", "unsigned long long int": "unsigned long long"}


def _plain(name):
    name = " ".join(_QUALIFIERS.sub(" ", name or "").split())
    return _REORDER.get(name, name)


class Types:
    """The project's own types: typedefs, struct fields and what its functions return. A field
    name used in several structs has the types of all of them."""

    def __init__(self):
        self.typedefs, self.fields, self.returns = {}, {}, {}
        self.private = {}  # static functions only ever called by name -> number of calls
        self.readers = set()  # functions that only take const pointers: asking twice is the same

    def to_json(self):
        return {"typedefs": self.typedefs, "fields": {k: sorted(v) for k, v in self.fields.items()},
                "returns": self.returns, "private": self.private, "readers": sorted(self.readers)}

    @classmethod
    def from_json(cls, data):
        types = cls()
        types.typedefs, types.returns, types.private = data["typedefs"], data["returns"], data["private"]
        types.fields = {k: set(v) for k, v in data["fields"].items()}
        types.readers = set(data["readers"])
        return types

    def resolve(self, name):
        """The basic type a type name stands for, or None (structs, pointers, unknown)."""
        name = _plain(name)
        for _ in range(5):
            if name in BASE_TYPES:
                return name
            name = self.typedefs.get(name)
            if name is None:
                return None
        return None

    def limits(self, name):
        basic = self.resolve(name)
        if basic is None:
            return None
        size, signed = BASE_TYPES[basic]
        return (-(1 << (8 * size - 1)), (1 << (8 * size - 1)) - 1) if signed \
            else (0, (1 << (8 * size)) - 1)


def read_types(src_dir):
    """Types declared anywhere in a source tree."""
    types, sources = Types(), []
    for path in sorted(src_dir.rglob("*")):
        if path.suffix.lower() in cs.SOURCE_SUFFIXES and path.is_file():
            sources.append(path.read_text(errors="replace"))
            add_types(types, sources[-1])
    for code in sources:  # after all typedefs are known
        _read_definitions(types, code)
    types.private = _private_functions(sources)
    return types


COMMENT_RE = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"', re.S)
STATIC = r"^[ \t]*(?:\w+[ \t]+)*?static\b[^;{}()=]*?(\w+)\s*\([^;{}]*\)"
STATIC_DEFINITION_RE = re.compile(STATIC + r"\s*\{", re.M)
STATIC_PROTOTYPE_RE = re.compile(STATIC + r"[^;{}()]*;", re.M)
NAME_RE = re.compile(r"\b(\w+)\b(\s*\()?")


def _private_functions(sources):
    """Static functions defined once whose name is always followed by an argument list: nobody has
    their address, so the calls in the text are all there are. {name: number of calls}"""
    sources = [COMMENT_RE.sub(" ", code) for code in sources]
    defined = Counter(name for code in sources for name in STATIC_DEFINITION_RE.findall(code))
    names = {name for name, times in defined.items() if times == 1}
    called, other = Counter(), set()
    for code in sources:
        for name, call in NAME_RE.findall(code):
            if name in names:
                called[name] += 1
                if not call:
                    other.add(name)
        called.subtract(name for name in STATIC_PROTOTYPE_RE.findall(code) if name in names)
    return {name: called[name] - 1 for name in names - other}


# `MY_EXPORT size_t length_of(const T *x) {`: an unknown macro in front hides the type from the
# parser, so definitions are also read line by line.
DEFINITION_RE = re.compile(r"^((?:[A-Za-z_]\w*[ \t]+)+)(\**)(\w+)[ \t]*\(([^;{}()]*)\)\s*\{", re.M)


def _read_definitions(types, code):
    for words, pointer, name, parameters in DEFINITION_RE.findall(code):
        words = _plain(words).split()
        if words[0] in ("else", "return", "typedef", "struct") or name in cs.LITERALS:
            continue
        for start in range(len(words)):  # the longest known type name at the end
            if not pointer and types.resolve(" ".join(words[start:])):
                types.returns[name] = " ".join(words[start:])
                break
        types.returns.setdefault(name, words[-1] + pointer)
        pointers = [p for p in parameters.split(",") if "*" in p]
        if pointers and all(re.search(r"\bconst\b[^*]*\*", p) for p in pointers):
            types.readers.add(name)


def add_types(types, code):
    for node in cs.walk(cs.parse(code)):
        if node.type not in ("type_definition", "field_declaration", "function_definition"):
            continue
        kind = node.child_by_field_name("type")
        if kind is None:
            continue
        base = _plain(cs.text(kind))
        for declarator in node.children_by_field_name("declarator"):
            if node.type == "type_definition":
                if declarator.type == "type_identifier" and kind.type != "struct_specifier":
                    types.typedefs.setdefault(cs.text(declarator), base)
            elif node.type == "field_declaration":
                name, suffix = _declared(declarator)
                if name:
                    types.fields.setdefault(name, set()).add(base + suffix)
            elif declarator.type == "function_declarator":  # a pointer result is no number
                name = declarator.child_by_field_name("declarator")
                if name is not None:
                    types.returns.setdefault(cs.text(name), base)
                    if _only_reads(declarator):
                        types.readers.add(cs.text(name))


def _only_reads(declarator):
    parameters = declarator.child_by_field_name("parameters")
    pointers = [cs.text(p) for p in parameters.named_children if "*" in cs.text(p)]
    return bool(pointers) and all(re.match(r"\s*(struct\s+)?const\b|.*\bconst\b.*\*", p, re.S)
                                  for p in pointers)


def _declared(node):
    suffix = ""
    while node is not None and node.type in ("pointer_declarator", "array_declarator"):
        suffix += "*" if node.type == "pointer_declarator" else "[]"
        node = node.child_by_field_name("declarator")
    return (cs.text(node), suffix) if node is not None and node.type == "field_identifier" \
        else (None, "")


# ---------------------------------------------------------------- failures


class Failure:
    """What the fix rejects: `value operator bound`. The bound is a number, or a node test
    (matches) when it is an expression. With neither, any bound in this direction will do."""

    def __init__(self, operator, number=None, matches=None):
        self.operator, self.number, self.matches = operator, number, matches

    def any_bound(self):
        return Failure(self.operator)


def _empty(limits, failure):
    """Does no value within the limits fail?"""
    low, high = limits
    n = failure.number
    return {"<": low >= n, "<=": low > n, ">": high <= n, ">=": high < n,
            "==": n < low or n > high, "!=": low == high == n}[failure.operator]


# ---------------------------------------------------------------- one function


class Fact:
    """`left operator right` holds. node is the branch that decided it."""

    def __init__(self, left, operator, right, node):
        self.left, self.operator, self.right, self.node = left, operator, right, node


ENTRY = None


class Values:
    def __init__(self, m, lookup=None):
        self.m, self.types = m, getattr(m, "types", None) or Types()
        self.lookup = lookup
        self._text, self._regions = {}, {}
        self._facts, self._outcomes, self._copies = {}, {}, None  # remembered answers
        self._busy, self._helper_calls, self._wrapped = set(), None, False
        self._declared = {p["name"]: p.get("type") for p in m.parameters}
        for n in m.nodes.values():
            if n["label"] in ("LOCAL", "IDENTIFIER") and n.get("name") and \
                    n.get("type") not in (None, "ANY"):
                self._declared.setdefault(n["name"], n["type"])
        self._level, self._steps = 0, 0
        self._writes = self._find_writes()
        self._points = self._find_points()

    # ---- syntax

    def inner(self, nid):
        """The node without casts and macro wrappers: `MIN(a, b)` -> its expansion."""
        m = self.m
        while True:
            nid = m.strip(nid)
            block = m.expansion(nid)
            kids = m.children.get(block, []) if block is not None else []
            if len(kids) != 1 or m.node(kids[0])["label"] == "CONTROL_STRUCTURE":
                return nid
            nid = kids[0]

    def text(self, nid):
        """Canonical text: no casts or spaces, macros expanded, sums and products sorted, so
        `(size_t) h * w` and `w*h` are the same value."""
        if nid not in self._text:
            self._text[nid] = self._make_text(self.inner(nid))
        return self._text[nid]

    def _make_text(self, nid):
        m, n = self.m, self.m.node(nid)
        name = n.get("name", "")
        if n["label"] != "CALL":
            return norm(m.code(nid)).replace("<unknown>", "")
        args = [self.text(a) for a in m.arguments(nid)]
        if name in FIELDS and len(args) == 2:
            return args[0] + FIELDS[name] + args[1]
        if name == INDIRECTION and args:
            return "*" + args[0]
        if name in ELEMENTS and len(args) == 2:
            return f"{args[0]}[{args[1]}]"
        if name in ARITHMETIC and len(args) == 2:
            sign = ARITHMETIC[name]
            return "(" + sign.join(sorted(args) if sign in "+*" else args) + ")"
        if not m.is_operator(nid):
            return f"{name}({','.join(args)})"
        return norm(m.code(nid))

    def _is_place(self, nid):
        """A variable, field, element or dereference: something that can be written."""
        n = self.m.node(nid)
        return n["label"] == "IDENTIFIER" or n.get("name") in FIELDS or n.get("name") in ELEMENTS

    def places(self, nid):
        return {self.text(d) for d in self.m.descendants(self.inner(nid)) if self._is_place(d)}

    def _find_writes(self):
        """place -> the CFG nodes that may change it."""
        m, writes = self.m, {}
        for call in m.calls():
            name, args = m.node(call).get("name", ""), m.arguments(call)
            if args and (name == ASSIGNMENT or name.startswith(OP + "assignment") or name in STEPS):
                writes.setdefault(self.text(args[0]), []).append(call)
            elif not m.is_operator(call) and m.expansion(call) is None:
                for arg in args:
                    arg = m.strip(arg)
                    if m.node(arg).get("name") == ADDRESS_OF and m.arguments(arg):
                        writes.setdefault(self.text(m.arguments(arg)[0]), []).append(call)
                    elif "*" in (self._declared.get(m.node(arg).get("name")) or ""):
                        writes.setdefault("*" + self.text(arg), []).append(call)
        return writes

    # ---- facts

    def _find_points(self):
        """value text -> branch points whose condition says something about it."""
        m, points = self.m, {}
        for root, ctrl in m.condition_of.items():
            if m.node(ctrl).get("control") == "SWITCH":
                continue
            for d in m.descendants(root):
                if len(m.succ.get(d, [])) == 2:
                    for truth in (True, False):
                        for fact in self.facts_of(d, truth):
                            points.setdefault(self.text(fact.left), set()).add((d, root))
        return points

    def facts_of(self, nid, truth):
        """What is known when the expression at nid is true (or false)."""
        m = self.m
        nid = self.inner(nid)
        name, args = m.node(nid).get("name", ""), m.arguments(nid)
        if name == NOT and args:
            return self.facts_of(args[0], not truth)
        if name == (AND if truth else OR):
            return [f for a in args for f in self.facts_of(a, truth)]
        if name in (AND, OR):
            return []
        if name in COMPARISONS and len(args) == 2:
            op = COMPARISONS[name] if truth else NEGATED[COMPARISONS[name]]
            left, right = (self._assigned(a) for a in args)
            return [f for f in (Fact(left, op, right, nid), Fact(right, SWAPPED[op], left, nid))
                    if not self._narrowed(f.left)]
        return [Fact(self._assigned(nid), "!=" if truth else "==", 0, nid)]

    def _assigned(self, nid):
        """`(n = f()) < 0` tests n."""
        inner = self.inner(nid)
        if self.m.node(inner).get("name") == ASSIGNMENT:
            return self.m.arguments(inner)[0]
        return nid

    def _narrowed(self, nid):
        """`(int) n > MAX` with a 64-bit n doesn't bound n."""
        m = self.m
        while m.node(nid).get("name") == CAST:
            outer, inner = self._cast_limits(nid), self.limits(m.arguments(nid)[-1])
            if outer and inner and outer[1] < inner[1] and outer[1] - outer[0] < inner[1] - inner[0]:
                return True
            nid = m.arguments(nid)[-1]
        return False

    def truth_edge(self, point, root):
        """The successor taken when the condition at point is true. `a || b` goes on to b when a
        is false; the whole condition being true leads into the statement's body."""
        m, successors = self.m, self.m.succ[point]
        node = point
        while node != root and node in m.parent:
            parent = m.parent[node]
            name, args = m.node(parent).get("name"), m.arguments(parent)
            if name in (AND, OR) and args and args[0] == node:
                right = set(m.descendants(args[1]))
                inside = [s for s in successors if s in right]
                if len(inside) == 1:
                    other = next(s for s in successors if s != inside[0])
                    return inside[0] if name == AND else other
            node = parent
        body = [c for c in m.children.get(m.condition_of[root], [])
                if c != root and m.node(c).get("order", 0) > m.node(root).get("order", 0)]
        if m.node(m.condition_of[root]).get("control") == "FOR":
            body = body[-1:]
        elif m.node(m.condition_of[root]).get("control") == "DO":
            body = [c for c in m.children.get(m.condition_of[root], []) if c != root]
        if body:
            inside = set(m.descendants(body[0]))
            hits = [s for s in successors if s in inside]
            if len(hits) == 1:
                return hits[0]
        return successors[0]

    def _region(self, target, places):
        """Walk back from target until something writes one of the places. Returns the nodes from
        which target is reached with the value unchanged, and the writes that reach it."""
        key = (target, frozenset(places))
        if key in self._regions:
            return self._regions[key]
        m = self.m
        kills = {w for p in places for w in self._writes.get(p, [])}
        region, writes, stack = {target}, set(), list(m.pred.get(target, []))
        if target == m.entry:
            writes.add(ENTRY)
        while stack:
            node = stack.pop()
            if m.node(node).get("name") in m.exits:
                continue
            if node in kills:
                writes.add(node)
                continue
            if node in region:
                continue
            region.add(node)
            if node == m.entry:
                writes.add(ENTRY)
            stack.extend(m.pred.get(node, []))
        self._regions[key] = region, writes
        return region, writes

    def _reaches(self, start, target, region, avoid):
        seen, stack = set(), [start]
        while stack:
            node = stack.pop()
            if node == target:
                return True
            if node == avoid or node in seen or node not in region:
                continue
            seen.add(node)
            stack.extend(self.m.succ.get(node, []))
        return False

    def facts(self, nid, target, write, region):
        """Facts about the value of nid at target on every path from this write of it."""
        text = self.text(nid)
        key = (text, target, write, id(region))  # regions are kept, so their ids stay unique
        if key not in self._facts:
            found = []
            for point, root in self._points.get(text, ()):
                truth = self._outcome(point, root, target, region, write)
                if truth is not None:
                    found += [f for f in self.facts_of(point, truth) if self.text(f.left) == text]
            self._facts[key] = found
        return self._facts[key]

    def _outcome(self, point, root, target, region, write):
        """The outcome the branch must have had when control is at target and the value is still
        the one written, or None if the branch can be avoided or doesn't decide."""
        key = (point, root, target, id(region), write)
        if key not in self._outcomes:
            self._outcomes[key] = self._find_outcome(point, root, target, region, write)
        return self._outcomes[key]

    def _find_outcome(self, point, root, target, region, write):
        m = self.m
        if point not in region or point == target:
            return None
        starts = [m.entry] if write is ENTRY else m.succ.get(write, [])
        if any(self._reaches(s, target, region, point) for s in starts):
            return None
        live = [s for s in m.succ[point] if self._reaches(s, target, region, point)]
        return live[0] == self.truth_edge(point, root) if len(live) == 1 else None

    # ---- ranges

    def _cast_limits(self, nid):
        m = self.m
        refs = [c for c in m.children.get(nid, []) if m.node(c)["label"] == "TYPE_REF"]
        return self.types.limits(m.code(refs[0])) if refs else None

    def type_names(self, nid):
        """Declared type names of an expression's value; empty when unknown."""
        m = self.m
        nid = self.inner(nid)
        n = m.node(nid)
        name = n.get("name", "")
        if n["label"] == "IDENTIFIER":
            declared = self._declared.get(name)
            return {declared} if declared else set()
        if name in FIELDS and len(m.arguments(nid)) == 2:
            return self.types.fields.get(m.code(m.arguments(nid)[1]), set())
        if name in ELEMENTS and m.arguments(nid):
            pointers = {_plain(t) for t in self.type_names(m.arguments(nid)[0])}
            if pointers and all(re.search(r"(\*|\[\w*\])$", t) for t in pointers):
                return {re.sub(r"\s*(\*|\[\w*\])$", "", t) for t in pointers}
            return set()
        if n["label"] == "CALL" and not m.is_operator(nid) and name in self.types.returns:
            return {self.types.returns[name]}
        return set()

    def limits(self, nid):
        """Smallest and largest value of the declared type, or None."""
        every = [self.types.limits(t) for t in self.type_names(nid)]
        if not every or None in every:
            return None
        return min(e[0] for e in every), max(e[1] for e in every)

    def range(self, nid, at, depth=0):
        """(lowest, highest) value of the expression when control is at this CFG node."""
        if nid == 0:
            return 0, 0
        with self._question():
            if self._steps > MAX_STEPS:
                return self.limits(nid) or ANYTHING
            return self._find_range(nid, at, depth)

    @contextmanager
    def _question(self):
        """Count the work for a question from outside, with everything it leads to."""
        self._steps = self._steps + 1 if self._level else 0
        self._level += 1
        try:
            yield
        finally:
            self._level -= 1

    def _find_range(self, nid, at, depth):
        m = self.m
        value = m.constant_value(nid)
        if value is not None:
            return value, value
        if m.node(nid).get("name") == CAST and m.arguments(nid):
            limits = self._cast_limits(nid) or ANYTHING
            return self._fit(self.range(m.arguments(nid)[-1], at, depth), limits)
        nid_inner = self.inner(nid)
        if nid_inner != m.strip(nid):
            return self.range(nid_inner, at, depth)
        name, args = m.node(nid).get("name", ""), m.arguments(nid)
        key = (nid, at)
        if depth > MAX_DEPTH or key in self._busy:
            return self.limits(nid) or ANYTHING
        self._busy.add(key)
        try:
            if name == CONDITIONAL and len(args) == 3:
                return self._choice(args, at, depth)
            limits = self.limits(nid) or ANYTHING
            if name in ARITHMETIC and len(args) == 2:
                limits = self._result_limits(ARITHMETIC[name], args)
                start = _calculate(ARITHMETIC[name], self.range(args[0], at, depth + 1),
                                   self.range(args[1], at, depth + 1))
                return self._narrow_all(nid, at, self._fit(start, limits), depth)
            if name in COMPARISONS or name in (NOT, AND, OR):
                return 0, 1
            if not self._is_place(nid):
                return self._narrow_all(nid, at, limits, depth) \
                    if m.node(nid)["label"] == "CALL" and not m.is_operator(nid) else limits
            region, writes = self._region(at, self.places(nid))
            found = [self._narrow(self._written(nid, w, limits, depth),
                                  self.facts(nid, at, w, region), depth) for w in writes]
            return _union(found) if found else limits
        finally:
            self._busy.discard(key)

    def _fit(self, found, limits):
        fitted = _fit(found, limits)
        self._wrapped = self._wrapped or fitted != found
        return fitted

    def _choice(self, args, at, depth):
        """`a < b ? a : b` is at most the smaller of both; any other choice may be either."""
        a, b = self.range(args[1], at, depth + 1), self.range(args[2], at, depth + 1)
        kind = self.minimum_or_maximum(args)
        if kind == "min":
            return min(a[0], b[0]), min(a[1], b[1])
        if kind == "max":
            return max(a[0], b[0]), max(a[1], b[1])
        return _union([a, b])

    def minimum_or_maximum(self, args):
        test = self.inner(args[0])
        op = COMPARISONS.get(self.m.node(test).get("name"))
        if op not in ("<", "<=", ">", ">="):
            return None
        left, right = (self.text(a) for a in self.m.arguments(test))
        first, second = self.text(args[1]), self.text(args[2])
        if {left, right} != {first, second}:
            return None
        return "min" if (op[0] == "<") == (left == first) else "max"

    def _result_limits(self, sign, args):
        """C computes in the wider type of the operands, at least int. With an unknown type the
        result could wrap at any width, so a result that may be negative is unknown."""
        kinds = []
        for a in args:
            if self.m.constant_value(a) is not None:
                kinds.append("size_t" if SIZEOF in {self.m.node(d).get("name")
                                                    for d in self.m.descendants(a)} else "int")
                continue
            kind = self.basic_type(a)
            if kind is None:
                return ANYTHING
            kinds.append(kind)
        size = max([4] + [BASE_TYPES[k][0] for k in kinds])
        unsigned = any(BASE_TYPES[k] == (size, False) for k in kinds)
        return (0, (1 << (8 * size)) - 1) if unsigned else (-(1 << (8 * size - 1)),
                                                           (1 << (8 * size - 1)) - 1)

    def basic_type(self, nid):
        """The basic type an expression is computed in, or None."""
        m = self.m
        if m.node(nid).get("name") == CAST:
            refs = [c for c in m.children.get(nid, []) if m.node(c)["label"] == "TYPE_REF"]
            return self.types.resolve(m.code(refs[0])) if refs else None
        nid = self.inner(nid)
        if m.constant_value(nid) is not None:
            return "int"
        name = m.node(nid).get("name", "")
        if name in ARITHMETIC or name == CONDITIONAL:
            kinds = [self.basic_type(a) for a in m.arguments(nid)[-2:]]
            if None in kinds:
                return None
            widest = max(kinds, key=lambda k: (BASE_TYPES[k][0], not BASE_TYPES[k][1]))
            return widest if BASE_TYPES[widest][0] >= 4 else "int"
        kinds = {self.types.resolve(t) for t in self.type_names(nid)}
        if not kinds or None in kinds:
            return None
        return max(kinds, key=lambda k: (BASE_TYPES[k][0], not BASE_TYPES[k][1]))

    def _written(self, nid, write, limits, depth):
        """The range a write leaves behind."""
        m = self.m
        if write is ENTRY:
            found = m.entry_ranges.get(self.text(nid))
            return _fit(found, limits) if found else limits
        name, args = m.node(write).get("name", ""), m.arguments(write)
        if not args or self.text(args[0]) != self.text(nid):
            if not m.is_operator(write):
                return self._written_by_call(nid, write, limits)
            return limits  # an index or a base pointer changed: another element now
        if name == ASSIGNMENT:
            return self._fit(self.range(args[1], write, depth + 1), limits)
        if name in STEPS:
            low, high = self.range(args[0], write, depth + 1)
            return _fit((low + STEPS[name], high + STEPS[name]), limits)
        if name in COMPOUND:
            return self._fit(_calculate(COMPOUND[name], self.range(args[0], write, depth + 1),
                                   self.range(args[1], write, depth + 1)), limits)
        return limits

    def _written_by_call(self, nid, call, limits):
        """`f(&n)`: what the project's own f stores there, on every path that stores something."""
        m, text = self.m, self.text(nid)
        for index, arg in enumerate(m.arguments(call)):
            arg = m.strip(arg)
            if m.node(arg).get("name") == ADDRESS_OF and self.text(m.arguments(arg)[0]) == text:
                stored = output_range(self.lookup, m.node(call).get("name"), index)
                return _fit(stored, limits) if stored else limits
        return limits

    def _narrow_all(self, nid, at, start, depth):
        region, writes = self._region(at, self.places(nid))
        return _union([self._narrow(start, self.facts(nid, at, w, region), depth)
                       for w in writes] or [start])

    def _narrow(self, limits, facts, depth):
        low, high = limits
        for fact in facts:
            other = self.range(fact.right, fact.node, depth + 1)
            op = fact.operator
            if op in ("<", "<=", "=="):
                high = min(high, other[1] - (op == "<"))
            # `signed < sizeof(x)` compares as unsigned: a negative value passes `>=` checks
            if op in (">", ">=", "==") and not (low < 0 and self._unsigned(fact.right)):
                low = max(low, other[0] + (op == ">"))
            if op == "!=" and other[0] == other[1]:
                low, high = low + (low == other[0]), high - (high == other[0])
        return (low, high) if low <= high else limits  # contradictory: this path can't run

    def _unsigned(self, nid):
        if nid == 0:
            return False
        if any(self.m.node(d).get("name") == SIZEOF for d in self.m.descendants(nid)):
            return True
        basic = self.basic_type(nid)
        return basic is not None and BASE_TYPES[basic][0] >= 4 and not BASE_TYPES[basic][1]

    # ---- is a failure impossible?

    def excluded(self, nid, at, failure, depth=0, write=None):
        """Is it shown that `nid operator bound` can't hold when control is at this node? With
        write, only for the value that this CFG node wrote."""
        with self._question():
            return self._steps <= MAX_STEPS and self._is_excluded(nid, at, failure, depth, write)

    def _is_excluded(self, nid, at, failure, depth, write):
        if depth > MAX_DEPTH:
            return False
        if write is not None:
            region, writes = self._region(at, self.places(nid))
            if write not in writes or self._excluded_for(nid, at, failure, region, write, depth):
                return True
            written = self._written(nid, write, self.limits(nid) or ANYTHING, depth)
            return failure.number is not None and written != self.limits(nid) and _empty(written, failure)
        m = self.m
        if failure.number is not None and self.in_range(nid, at, failure):
            return True
        if self._excluded_by_facts(nid, at, failure, depth):
            return True
        nid = self.inner(nid)
        name, args = m.node(nid).get("name", ""), m.arguments(nid)
        if name == CONDITIONAL and len(args) == 3:
            each = [self.excluded(a, at, failure, depth + 1) for a in args[1:]]
            one_is_enough = (self.minimum_or_maximum(args), failure.operator[0]) in (
                ("min", ">"), ("max", "<"))
            return any(each) if one_is_enough else all(each)
        if name == OP + "subtraction" and len(args) == 2:
            return self._difference_excluded(nid, args, at, failure)
        return False

    def in_range(self, nid, at, failure):
        """Is no value of the expression's range a failure? A wrapped product looks small, so a
        range that holds a wrap or a cut shows nothing about values being too large."""
        before, self._wrapped = self._wrapped, False
        found = self.range(nid, at)
        wrapped, self._wrapped = self._wrapped, before
        return _empty(found, failure) and not (wrapped and failure.operator in (">", ">="))

    def may_wrap(self, nid, at):
        """Can this product or sum be larger than its type holds?"""
        before, self._wrapped = self._wrapped, False
        self.range(nid, at)
        wrapped, self._wrapped = self._wrapped, before
        return wrapped

    def _excluded_by_facts(self, nid, at, failure, depth):
        region, writes = self._region(at, self.places(nid))
        if not writes:
            return False
        for write in writes:
            if self._excluded_for(nid, at, failure, region, write, depth):
                continue
            # not checked itself: maybe what it was copied from is, `n = len; f(n)`
            args = self.m.arguments(write) if write is not ENTRY else []
            if not (args and self.m.node(write).get("name") == ASSIGNMENT
                    and self.text(args[0]) == self.text(nid)
                    and self.excluded(args[1], write, failure, depth + 1)):
                return self._copy_excluded(nid, at, failure, region, depth)
        return True

    def _excluded_for(self, nid, at, failure, region, write, depth):
        """Do the checks between this write of the value and the node rule the failure out?"""
        facts = self.facts(nid, at, write, region)
        if any(self._rules_out(f, failure) for f in facts):
            return True
        if failure.number is not None and \
                _empty(self._narrow(self.limits(nid) or ANYTHING, facts, depth), failure):
            return True
        return depth < 2 and self._helper_rules_out(nid, at, failure, region, write, depth)

    def _helper_rules_out(self, nid, at, failure, region, write, depth):
        """`if (overflows(n, 4)) return;`: does the project's own helper, on the outcome that
        lets control go on, only return for values that don't fail?"""
        if failure.number is None or self.lookup is None:
            return False
        text = self.text(nid)
        for call, point, root in self._helpers():
            callee = None if point not in region else self.lookup(self.m.node(call).get("name"))
            index = next((i for i, a in enumerate(self.m.arguments(call)) if self.text(a) == text),
                         None) if callee is not None and callee is not self.m else None
            if index is None:
                continue
            outcome = self._outcome(point, root, at, region, write)
            if outcome is None:
                continue
            for node, truth in self._parts(point, outcome):
                if node == call and returns_exclude(callee, self.lookup, index, truth, failure, depth):
                    return True
        return False

    def _helpers(self):
        """Calls of other functions in conditions: (call, branch point, condition root)."""
        if self._helper_calls is None:
            m = self.m
            self._helper_calls = [
                (self.inner(d), p, root) for root, ctrl in m.condition_of.items()
                if m.node(ctrl).get("control") != "SWITCH"
                for p in m.descendants(root) if len(m.succ.get(p, [])) == 2
                for d in m.descendants(p) if m.node(d)["label"] == "CALL" and not m.is_operator(d)
                and m.expansion(d) is None]
        return self._helper_calls

    def _parts(self, nid, truth):
        """(call, whether it returned nonzero) for calls an outcome of a condition decides."""
        m = self.m
        nid = self.inner(nid)
        name, args = m.node(nid).get("name", ""), m.arguments(nid)
        if name == NOT and args:
            return self._parts(args[0], not truth)
        if name == (AND if truth else OR):
            return [p for a in args for p in self._parts(a, truth)]
        if name in COMPARISONS and COMPARISONS[name] in ("==", "!=") and len(args) == 2:
            value = number(m.code(args[1]), m.constants)
            if value == 0:
                return self._parts(args[0], truth != (COMPARISONS[name] == "=="))
            return []
        return [(nid, truth)] if m.node(nid)["label"] == "CALL" and not m.is_operator(nid) else []

    def _copy_excluded(self, nid, at, failure, region, depth):
        """An earlier variable holds the same value: `n = a * b; if (n > MAX) return; f(a * b)`."""
        m, text = self.m, self.text(nid)
        if self._copies is None:  # value text -> the assignments that store it
            self._copies = {}
            for write in m.calls(ASSIGNMENT):
                self._copies.setdefault(self.text(m.arguments(write)[1]), []).append(write)
        for write in self._copies.get(text, ()):
            target = m.arguments(write)[0]
            if (write in region and self.text(target) != text and m.dominates(write, at)
                    and self._region(at, self.places(target))[1] == {write}
                    and self.excluded(target, at, failure, depth + 2)):
                return True
        return False

    def _rules_out(self, fact, failure):
        if failure.operator not in RULES_OUT[fact.operator]:
            return False
        if failure.number is not None:  # ranges have no holes, so `!=` needs its own look
            return fact.operator == "!=" and self.range(fact.right, fact.node) == \
                (failure.number, failure.number)
        if fact.right == 0:
            return False
        return failure.matches is None or failure.matches(self, fact.right)

    def _difference_excluded(self, nid, args, at, failure):
        """`a - b` after `b < a` is at least 1."""
        if failure.number is None or failure.operator not in ("<", "<=", "=="):
            return False
        smaller = self.text(args[1])
        region, writes = self._region(at, self.places(nid))
        for write in writes:
            lowest = None
            for fact in self.facts(args[1], at, write, region):
                if fact.right == 0 or fact.operator not in ("<", "<="):
                    continue
                gap = self._gap(self.text(args[0]), fact.right)
                if gap is not None:
                    lowest = max(lowest or 0, gap + (fact.operator == "<"))
            if lowest is None or not _empty((lowest, ANYTHING[1]), failure):
                return False
        return bool(writes) and bool(smaller)

    def _gap(self, larger, bound):
        """c when the bound is `larger - c`, else None."""
        if self.text(bound) == larger:
            return 0
        bound = self.inner(bound)
        args = self.m.arguments(bound)
        if self.m.node(bound).get("name") == OP + "subtraction" and self.text(args[0]) == larger:
            gap = self.m.constant_value(args[1])
            return gap if gap is not None and gap >= 0 else None
        return None

    def product_excluded(self, nid, at, failure):
        """The fix limits a product; is a product with this value as a factor limited here?"""
        text = self.text(nid)
        for place, points in self._points.items():
            if not place.startswith("(") or text not in place[1:-1].split("*"):
                continue
            for point, _ in points:
                for fact in self.facts_of(point, True):
                    if self.text(fact.left) == place and \
                            self._excluded_by_facts(fact.left, at, failure, 0):
                        return True
        return False

    # ---- does the value fit its parameter?

    def fits_size(self, nid, at, depth=0):
        """Was the value never cut down to size_t or wrapped by a product on its way here? False
        when that isn't shown."""
        m = self.m
        nid = self.inner(nid)
        if m.constant_value(nid) is not None:
            return True
        if depth > MAX_DEPTH or not self._is_place(nid):
            return False
        names = self.type_names(nid)
        if not names or any(self.types.resolve(t) in FIXED_WIDE | {None} for t in names):
            return False
        for write in self._region(at, self.places(nid))[1]:
            args = m.arguments(write) if write is not ENTRY else []
            if not args or m.node(write).get("name") != ASSIGNMENT or \
                    self.text(args[0]) != self.text(nid):
                continue
            source = self.inner(args[1])
            wide = any(self.types.resolve(t) in FIXED_WIDE for d in m.descendants(source)
                       for t in (self.type_names(d) if self._is_place(d) or
                                 m.node(d)["label"] == "CALL" else ()))
            product = any(m.node(d).get("name") == OP + "multiplication"
                          and sum(not m.is_constant(a) for a in m.arguments(d)) > 1
                          for d in m.descendants(source))
            cast_away = m.node(args[1]).get("name") == CAST and \
                m.node(source).get("name") in ARITHMETIC
            if wide or product or cast_away:
                return False
        return True


def _fit(found, limits):
    """A result that doesn't fit its type wraps: then any value of the type is possible."""
    return found if limits[0] <= found[0] and found[1] <= limits[1] else limits


def _union(ranges):
    return min(r[0] for r in ranges), max(r[1] for r in ranges)


def _calculate(sign, a, b):
    if sign == "+":
        return a[0] + b[0], a[1] + b[1]
    if sign == "-":
        return a[0] - b[1], a[1] - b[0]
    if sign == "*":
        corners = [x * y for x in a for y in b]
        return min(corners), max(corners)
    if sign == "/" and b[0] > 0 and a[0] >= 0:
        return a[0] // b[1], a[1] // b[0]
    if sign == "%" and b[0] > 0 and a[0] >= 0:
        return 0, min(a[1], b[1] - 1)
    if sign == "<<" and a[0] >= 0 and b[0] >= 0 and b[1] < 64:
        return a[0] << b[0], a[1] << b[1]
    if sign == ">>" and a[0] >= 0 and b[0] >= 0 and b[1] < 64:
        return a[0] >> b[1], a[1] >> b[0]
    if sign == "&" and (a[0] >= 0 or b[0] >= 0):
        return 0, min(x[1] for x in (a, b) if x[0] >= 0)
    return ANYTHING


def of(m, lookup=None):
    """The analysis of a function, made once."""
    if getattr(m, "values", None) is None:
        m.values = Values(m, lookup)
    return m.values


class CallerRanges:
    """What the callers of private functions pass for each parameter, one level up. A function has
    ranges only if every call in the source text was seen in a graph, with the right number of
    arguments; then no caller can pass anything else."""

    def __init__(self, private):
        self.private, self.calls = private, {}

    def add(self, m):
        calls = [c for c in m.calls() if m.node(c).get("name") in self.private]
        v = Values(m) if calls else None
        for call in calls:
            at = m.cfg_node(call)
            self.calls.setdefault(m.node(call)["name"], []).append(
                [None if v.may_wrap(a, at) else v.range(a, at) for a in m.arguments(call)])

    def of(self, m):
        """{parameter: (low, high)} for a function."""
        calls, parameters = self.calls.get(m.name, []), sorted(m.parameters, key=lambda p: p["index"])
        if not calls or len(calls) != self.private.get(m.name) or \
                any(len(c) != len(parameters) for c in calls):
            return {}
        found = {}
        for parameter, ranges in zip(parameters, zip(*calls, strict=True), strict=True):
            limits = m.types.limits(parameter.get("type") or "")
            if limits and None not in ranges:
                low, high = _union(list(ranges))
                if limits[0] <= low and high <= limits[1] and (low, high) != limits:
                    found[parameter["name"]] = (low, high)
        return found


def output_range(lookup, name, index, depth=2):
    """Range of what a function writes through its pointer parameter at index, or None."""
    callee = lookup(name) if lookup else None
    if callee is None or depth == 0:
        return None
    params = [p["name"] for p in callee.parameters if p.get("index") == index + 1]
    if not params:
        return None
    v = of(callee, lookup)
    stores = [w for w in v._writes.get("*" + params[0], [])
              if callee.node(w).get("name") == ASSIGNMENT]
    if not stores or len(stores) != len(v._writes["*" + params[0]]):
        return None  # written in a way we can't follow
    return _union([v.range(callee.arguments(w)[1], w) for w in stores])


def returns_exclude(callee, lookup, index, truth, failure, depth):
    """Does the function only return nonzero (truth) or zero when its parameter doesn't fail?"""
    name = next((p["name"] for p in callee.parameters if p.get("index") == index + 1), None)
    uses = [n for n, x in callee.nodes.items() if x["label"] == "IDENTIFIER" and x.get("name") == name]
    if name is None or not uses:
        return False
    v, matching = of(callee, lookup), 0
    for nid, node in callee.nodes.items():
        if node["label"] != "RETURN" or not callee.children.get(nid):
            continue
        value = callee.children[nid][0]
        result = number(callee.code(value), callee.constants)
        if result is not None and bool(result) != truth:
            continue
        matching += 1
        if not v.excluded(uses[0], callee.cfg_node(nid), failure, depth + 1):
            return False
    return matching > 0


def number(text, constants=None):
    """The value of a constant as the fix wrote it: numbers, characters, NULL and booleans."""
    bare = re.sub(r"^(\((?:const |struct |unsigned )*\w+\s*\**\))+", "", (text or "").strip()).strip()
    bare = re.sub(r"^\((.*)\)$", r"\1", bare)
    if bare in ("NULL", "nullptr", "false", "FALSE") or re.fullmatch(r"[A-Z]\w*False", bare):
        return 0
    if bare in ("true", "TRUE") or re.fullmatch(r"[A-Z]\w*True", bare):
        return 1
    char = re.fullmatch(r"'(\\?.)'", bare)
    if char:
        return {"\\0": 0, "\\n": 10, "\\r": 13, "\\t": 9}.get(char[1], ord(char[1][-1]))
    return evaluate(bare, constants) if bare else None
