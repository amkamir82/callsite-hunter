"""Carry a learned rule over to similar functions: what must be checked after `get_block()` must
be checked after `put_block()` too, if it fails in the same way.

Only rules about a returned value are carried over. A function g gets the rule of f when

  1. both fail in the way the rule tests: they return NULL, a negative number, false, or fewer
     bytes than asked for (so the rule can be stated for g at all), and
  2. at least two independent signs say they belong together: names that differ in one word,
     opposite directions (get/put), the same kinds of parameters, the same calls inside, or the
     same callers.

The scan then checks g's calls like any other, and drops the rule when g's own callers don't
mostly follow it (scan.py).
"""

import copy
import re
from collections import Counter, defaultdict
from math import log, sqrt

from . import csyntax as cs
from . import shortread

NULL, NEGATIVE, FALSE, COUNT = "null", "negative", "false", "count"
MIN_SIGNS = 2
MAX_SIMILAR = 5  # per rule

OPPOSITES = {frozenset(p) for p in (
    ("get", "put"), ("read", "write"), ("load", "save"), ("import", "export"), ("decode", "encode"),
    ("input", "output"), ("in", "out"), ("unpack", "pack"), ("decompress", "compress"), ("from", "to"))}
WORD_RE = re.compile(r"[A-Z]+(?![a-z])\d*|[A-Z]?[a-z]+\d*|\d+")
NULL_RE = re.compile(r"^(?:NULL|nullptr|0)$")
FALSE_RE = re.compile(r"^(?:\w*false)$", re.I)


class Function:
    """What similarity needs to know about one function definition."""

    def __init__(self, name, parameters, before, node):
        self.name, self.words = name, [w.lower() for w in WORD_RE.findall(name)]
        self.pointer = "*" in before
        self.void = not self.pointer and bool(re.search(r"\bvoid\b", before))
        self.parameters = [(shortread.declared_name(p), cs.text(p)) for p in parameters]
        self.roles = [_role(*p) for p in self.parameters]
        body = node.child_by_field_name("body")
        self.calls = {cs.callee_name(c) for c in cs.calls(body)} - {None}
        self.failures = set(self._failures(body))

    def _failures(self, body):
        own = {name for name, _ in self.parameters}
        for node in cs.walk(body):
            if node.type != "return_statement" or not node.named_children or self.void:
                continue
            value = cs.bare(node.named_children[0])
            if self.pointer and NULL_RE.match(value) and not _only_for(node, own):
                yield NULL
            elif not self.pointer and value.startswith("-"):
                yield NEGATIVE
            elif not self.pointer and FALSE_RE.match(value):
                yield FALSE
        if not self.pointer and not self.void and self.roles.count("bytes") == 1 and "size" in self.roles:
            yield COUNT


def _only_for(node, own):
    """Is this return taken only because a parameter itself is NULL? `if (list == NULL) return
    NULL;` is no failure a caller with a valid list has to expect."""
    test = next((a for a in cs.ancestors(node) if a.type == "if_statement"), None)
    if test is None:
        return False
    tests = list(cs.atoms(test.child_by_field_name("condition")))
    return bool(tests) and all(t.is_zero_test() and cs.bare(t.left) in own for t in tests)


def _role(name, declaration):
    kind = re.sub(rf"\b{re.escape(name)}\b(?=\W*$)", "", declaration) if name else declaration
    plain = re.sub(r"\bconst\b|\[\w*\]|\s+", "", kind)
    if shortread.BYTES_RE.match(plain):
        return "bytes"
    if "*" in kind:
        return plain
    if re.search(r"size|len|count|num|bytes|^n$", name, re.I) or re.search(r"size", kind, re.I):
        return "size"
    return "number" if shortread.SIZE_RE.search(kind) else plain


class Source:
    """The functions of a source tree and who calls them."""

    def __init__(self, src):
        self.functions, self.callers = {}, defaultdict(Counter)
        for path in sorted(src.rglob("*")):
            if path.suffix.lower() in cs.SOURCE_SUFFIXES and path.is_file():
                code = shortread.prepare(path.read_text(errors="replace"))
                for name, parameters, before, node in shortread.functions(cs.parse(code)):
                    function = Function(name, parameters, before, node)
                    known = self.functions.get(name)
                    if known is None or len(function.calls) > len(known.calls):
                        self.functions[name] = function
                    for callee in function.calls:
                        self.callers[callee][path, name] += 1
        users = Counter(c for f in self.functions.values() for c in f.calls)
        self.weight = {c: log(len(self.functions) / n) for c, n in users.items()}

    def signs(self, f, g):
        """The independent signs that f and g belong together."""
        found = []
        changed = [{a, b} for a, b in zip(f.words, g.words, strict=False) if a != b]
        if len(f.words) == len(g.words) and len(changed) == 1 and frozenset(changed[0]) in OPPOSITES:
            found.append("opposite directions")
        if _one_word_apart(f.words, g.words):
            found.append("similar names")
        if f.roles and sorted(f.roles) == sorted(g.roles):
            found.append("same kinds of parameters")
        every = sum(self.weight[c] for c in f.calls | g.calls)
        if f.calls and every and sum(self.weight[c] for c in f.calls & g.calls) / every >= 0.5:
            found.append("same calls inside")
        a, b = self.callers[f.name], self.callers[g.name]
        both = len(a.keys() & b.keys())
        if both >= 2 and both / sqrt(len(a) * len(b)) >= 0.4:
            found.append("same callers")
        return found


def _one_word_apart(a, b):
    if min(len(a), len(b)) < 2 or abs(len(a) - len(b)) > 1 or len(set(a) & set(b)) < (2 if len(a) > 2 else 1):
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b, strict=True)) == 1
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def failure_of(rule):
    """Which kind of failure the rule's check looks for, or None."""
    other, operator = rule["check"].get("compared_to"), rule["check"].get("operator")
    if not isinstance(other, dict):
        return FALSE if operator == "!" else None
    text = re.sub(r"\([\w\s*]+\*\s*\)|\s", "", other["text"])
    if other["kind"] == "argument":
        return COUNT
    if operator == "<" and text == "0" or operator == "==" and text == "-1":
        return NEGATIVE
    if operator == "==" and text in ("NULL", "nullptr"):
        return NULL
    return FALSE if operator == "==" and FALSE_RE.match(text) else None


def carried_over(patterns, src):
    """New rules for functions similar to the callees of the learned ones."""
    rules = [p for p in patterns if p["type"] == "I" and p["check"]["value"]["kind"] == "return"
             and failure_of(p)]
    if not rules:
        return []
    source, taken, result = Source(src), {p["callee"] for p in patterns}, []
    for rule in rules:
        f, failure = source.functions.get(rule["callee"]), failure_of(rule)
        if f is None or failure not in f.failures or cs.is_release(f.name):
            continue
        similar = []
        for g in source.functions.values():
            if g.name not in taken and failure in g.failures and source.callers[g.name] \
                    and not cs.is_release(g.name):
                signs = source.signs(f, g)
                if len(signs) >= MIN_SIGNS:
                    similar.append((-len(signs), -sum(source.callers[g.name].values()), g.name, signs))
        for _, _, name, signs in sorted(similar)[:MAX_SIMILAR]:
            taken.add(name)
            result.append(_restated(rule, source.functions[name], failure, signs))
    return result


def _restated(rule, g, failure, signs):
    new = copy.deepcopy(rule)
    new.update(id=f"{rule['id']}~{g.name}", callee=g.name, file=None, function=None,
               similar_to={"callee": rule["callee"], "signs": signs})
    new.pop("examples", None)
    if failure == COUNT:
        new["check"]["compared_to"]["index"] = g.roles.index("size")
    return new
