"""Our graph layer: the code property graph of each function, independent of the backend.

A backend (Joern today, maybe LLVM later) exports functions in this JSON shape:

  one JSON object per line (JSON Lines), one per function:
  {   "name": "read_header_tga", "file": "src/gd_tga.c", "line": 150,
      "parameters": [{"name": "ctx", "type": "gdIOCtx*", "index": 1}],
      "entry": 1, "exit": 2,
      "nodes": [{"id": 7, "label": "CALL", "code": "gdGetBuf(...)", "name": "gdGetBuf",
                 "line": 194, "arg_index": -1, "type": "int"}],
      "ast": [[parent, child], ...],       # syntax tree, children in order
      "cfg": [[from, to], ...],            # control flow between expressions
      "ddg": [[from, to, "variable"], ...],  # a definition of variable reaching a use
      "conditions": [[control_structure, condition_root], ...]
  }

Node labels follow Joern's: CALL (including operators such as `<operator>.assignment`),
IDENTIFIER, LITERAL, FIELD_IDENTIFIER, CONTROL_STRUCTURE, RETURN, BLOCK, METHOD, METHOD_RETURN.
"""

import json
import re

UNKNOWN_MACRO = "<unknown> "
ASSIGNMENT = "<operator>.assignment"
UNKNOWN_ASSIGNMENT = "<operator>.assignmentUnknown"  # ours: writes something we can't see
ADDRESS_OF = "<operator>.addressOf"
INDIRECTION = "<operator>.indirection"
CAST = "<operator>.cast"
SIZEOF = "<operator>.sizeOf"


def norm(code):
    return re.sub(r"\s+", "", code or "")


def bare(code):
    """Code without spaces, parentheses around it, or Joern's mark for unresolved names."""
    code = norm(code).replace("<unknown>", "")
    while code.startswith("(") and _closes(code, 0) == len(code) - 1:
        code = code[1:-1]
    return code


def _closes(code, start):
    """Index of the parenthesis closing the one at start, or -1. Skips strings and characters."""
    depth, quote, i = 0, None, start
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def source_arguments(code):
    """The argument texts of `NAME(a, g(b, c))`: ["a", "g(b, c)"]. None if it isn't a whole call."""
    match = re.match(r"\s*\w+\s*\(", code)
    if not match or _closes(code, match.end() - 1) != len(code.rstrip()) - 1:
        return None
    inner = code.rstrip()[match.end():-1]
    found, start, i = [], 0, 0
    while i < len(inner):
        if inner[i] in "([{\"'":
            end = _closes(inner, i) if inner[i] in "([{" else _string_end(inner, i)
            i = end if end > i else i
        elif inner[i] == ",":
            found.append(inner[start:i].strip())
            start = i + 1
        i += 1
    last = inner[start:].strip()
    return found + [last] if found or last else []


def _string_end(code, start):
    match = re.match(r"""(["'])(?:\\.|(?!\1).)*\1""", code[start:], re.S)
    return start + match.end() - 1 if match else -1


class Method:
    def __init__(self, data):
        self.name = data["name"]
        self.signature = data.get("signature", "")
        self.file = data.get("file", "")
        self.line = data.get("line")
        self.parameters = data.get("parameters", [])
        self.entry, self.exit = data["entry"], data["exit"]
        self.nodes = {n["id"]: n for n in data["nodes"]}
        for n in data["nodes"]:  # a macro from a header Joern has not seen: "<unknown> NULL"
            if (n.get("code") or "").startswith(UNKNOWN_MACRO):
                n["code"] = n["code"][len(UNKNOWN_MACRO):]
        self._macro_arguments = {}
        self.entry_ranges = {}  # parameter -> range, if all callers are known (values.CallerRanges)
        self.children, self.parent = {}, {}
        for parent, child in data.get("ast", []):
            self.children.setdefault(parent, []).append(child)
            self.parent[child] = parent
        for kids in self.children.values():
            kids.sort(key=lambda c: self.nodes.get(c, {}).get("order", 0))
        for nid in self.calls(ASSIGNMENT):  # code Joern can't parse may leave only one side
            if len(self.arguments(nid)) != 2:
                self.nodes[nid]["name"] = UNKNOWN_ASSIGNMENT
        self.succ, self.pred = {}, {}
        for a, b in data.get("cfg", []):
            self.succ.setdefault(a, []).append(b)
            self.pred.setdefault(b, []).append(a)
        self.ddg_out, self.ddg_in = {}, {}
        for a, b, var in data.get("ddg", []):
            self.ddg_out.setdefault(a, []).append((b, var))
            self.ddg_in.setdefault(b, []).append((a, var))
        self.condition_of = {cond: ctrl for ctrl, cond in data.get("conditions", [])}
        self.constants = {}  # the project's constant macros and their values, set by the scan
        self.exits = set()  # names of calls that never return (exit, ERREXIT, ...), set by the scan
        self._dom = None
        self.types = None  # the project's declared types (values.Types), set by the scan
        self.values = None  # what values.py worked out about this function
        self.branch_points, self.tested = None, {}  # match.py's answers about its conditions

    # ---- syntax ----

    def node(self, nid):
        return self.nodes[nid]

    def code(self, nid):
        return self.nodes[nid].get("code", "")

    def calls(self, name=None):
        return [nid for nid, n in self.nodes.items()
                if n["label"] == "CALL" and (name is None or n.get("name") == name)]

    def expansion(self, nid):
        """The block holding a macro use's expansion, or None if the node isn't one."""
        if self.nodes[nid]["label"] != "CALL":
            return None
        return next((c for c in self.children.get(nid, []) if self.nodes[c]["label"] == "BLOCK"), None)

    def arguments(self, call):
        """The call's arguments in order (index 0 = first argument)."""
        if self.expansion(call) is not None:
            if call not in self._macro_arguments:
                self._macro_arguments[call] = self._find_macro_arguments(call)
            return self._macro_arguments[call]
        args = [c for c in self.children.get(call, []) if self.nodes[c].get("arg_index", 0) >= 1]
        return sorted(args, key=lambda c: self.nodes[c]["arg_index"])

    def _find_macro_arguments(self, call):
        """A macro use's arguments as written. Joern keeps only those it doesn't find in the
        expansion, next to the expansion itself, so their numbers don't match the source."""
        kept = [c for c in self.children[call] if self.nodes[c]["label"] != "BLOCK"
                and self.nodes[c].get("arg_index", 0) >= 1]
        texts = source_arguments(self.code(call))
        if texts is None:  # no argument list, or code cut off by the exporter
            return sorted(kept, key=lambda c: self.nodes[c]["arg_index"])
        block, found = self.expansion(call), []
        for text in texts:
            places = kept + [d for d in self.descendants(block) if d != block]
            node = next((c for c in places if bare(self.code(c)) == bare(text)), None)
            if node is None:  # dropped or rewritten by the macro: keep its place in the list
                node = -len(self.nodes) - 1
                self.nodes[node] = {"id": node, "label": "UNKNOWN", "code": text,
                                    "line": self.nodes[call].get("line")}
            found.append(node)
        return found

    def descendants(self, nid):
        stack, out = [nid], []
        while stack:
            n = stack.pop()
            out.append(n)
            stack.extend(self.children.get(n, []))
        return out

    def ancestors(self, nid):
        while nid in self.parent:
            nid = self.parent[nid]
            yield nid

    def is_operator(self, nid):
        n = self.nodes[nid]
        return n["label"] == "CALL" and n.get("name", "").startswith("<operator")

    def enclosing_condition(self, nid):
        """(control structure, condition root) if the node is inside a condition, else None."""
        for anc in [nid, *self.ancestors(nid)]:
            if anc in self.condition_of:
                return self.condition_of[anc], anc
        return None

    def is_macro_block(self, nid):
        """A macro use is a CALL whose BLOCK child holds the expansion: `ReadOK(f, b, n)` ->
        CALL ReadOK -> BLOCK -> `gdGetBuf(b, n, f) == n`. The block passes its value on."""
        parent = self.parent.get(nid)
        return (self.nodes[nid]["label"] == "BLOCK" and parent is not None
                and self.nodes[parent]["label"] == "CALL")

    def is_transparent(self, nid):
        """Nodes a value passes through unchanged: casts, macro uses and their expansion blocks."""
        n = self.nodes[nid]
        if n.get("name") == CAST or self.is_macro_block(nid):
            return True
        return n["label"] == "CALL" and any(self.is_macro_block(c) for c in self.children.get(nid, []))

    def value_parent(self, call):
        """Where the call's value goes, skipping casts and macros: (parent, child on the way)."""
        child = call
        parent = self.parent.get(call)
        while parent is not None and self.is_transparent(parent):
            child, parent = parent, self.parent.get(parent)
        return parent, child

    def terms(self, nid):
        """Normalized codes of the identifiers, field accesses and indirections in a subtree."""
        out = set()
        for d in self.descendants(nid):
            n = self.nodes[d]
            if n["label"] == "IDENTIFIER" or (n["label"] == "CALL" and n.get("name") in (
                    "<operator>.fieldAccess", "<operator>.indirectFieldAccess",
                    "<operator>.indirectIndexAccess", INDIRECTION)):
                out.add(norm(n.get("code")))
        return out

    def is_constant(self, nid):
        """No variables at all: literals, sizeof, enum-like ALL_CAPS names and the project's
        own constant macros (`#define gdMaxColors 256`)."""
        stack = [nid]
        while stack:
            d = stack.pop()
            n = self.nodes[d]
            if n.get("name") == SIZEOF:
                continue
            if n["label"] == "UNKNOWN" and not re.fullmatch(r"[A-Z0-9_]+|\".*\"|'.*'", n["code"], re.S):
                return False
            name = n.get("name", "")
            if n["label"] == "IDENTIFIER" and not (re.fullmatch(r"[A-Z_][A-Z0-9_]*", name)
                                                   or name in self.constants):
                return False
            if n["label"] == "CALL" and not self.is_operator(d) and not name.isupper() \
                    and not self.is_transparent(d):
                return False
            stack.extend(self.children.get(d, []))
        return True

    def constant_value(self, nid):
        """The integer value of a constant expression node, or None: literals, the project's
        macros, sizeof of a type or array, and arithmetic on those."""
        from .constants import evaluate, type_size
        nid = self.strip(nid)
        n = self.nodes[nid]
        if n["label"] == "LITERAL":
            return evaluate(n.get("code", ""))
        if n["label"] == "IDENTIFIER":
            return self.constants.get(n.get("name")) if isinstance(self.constants, dict) else None
        if n.get("name") == SIZEOF:
            args = self.arguments(nid) or self.children.get(nid, [])
            if args:
                target = self.nodes[args[0]]
                return type_size(target.get("type") or "") or type_size(target.get("code", ""))
            inner = re.sub(r"^sizeof\s*\(?|\)?$", "", n.get("code", "")).strip()
            return type_size(inner)
        ops = {"<operator>.addition": "+", "<operator>.subtraction": "-",
               "<operator>.multiplication": "*", "<operator>.division": "/",
               "<operator>.shiftLeft": "<<"}
        if n.get("name") in ops:
            values = [self.constant_value(a) for a in self.arguments(nid)]
            if len(values) == 2 and None not in values:
                return evaluate(f"{values[0]} {ops[n['name']]} {values[1]}")
        return None

    def strip(self, nid):
        """The node without casts around it."""
        while self.nodes[nid].get("name") == CAST:
            args = self.arguments(nid)
            if not args:
                break
            nid = args[-1]
        return nid

    # ---- control flow ----

    def cfg_node(self, nid):
        """The CFG node standing for a syntax node: the node itself, or its last-evaluated part."""
        if nid in self.succ or nid in self.pred:
            return nid
        for d in reversed(self.descendants(nid)):
            if d in self.succ or d in self.pred:
                return d
        return nid

    def dominators(self):
        """Which nodes are on every path from the function's entry to which others."""
        if self._dom is None:
            self._dom = _dominators(self.entry, self.succ, self.pred)
        return self._dom

    def dominates(self, a, b):
        return self.dominators().dominates(a, b)

    def reachable(self, start):
        seen, stack = set(), list(self.succ.get(start, []))
        while stack:
            n = stack.pop()
            if n not in seen:
                seen.add(n)
                stack.extend(self.succ.get(n, []))
        return seen

    def branch_targets(self, condition_root):
        """CFG successors of a condition: where the true and false branches start."""
        return self.succ.get(self.cfg_node(condition_root), [])


class Dominators:
    """The dominator tree. a dominates b if b is in a's subtree, which a numbering of the tree
    tells at once; sets of dominators would take quadratic space in long functions."""

    def __init__(self, entry, order, idom):
        kids = {}
        self.depth = {entry: 0}  # how many nodes dominate a node, itself not counted
        for node in order[1:]:  # a node's immediate dominator comes before it in this order
            kids.setdefault(idom[node], []).append(node)
            self.depth[node] = self.depth[idom[node]] + 1
        self._first, self._last, stack = {}, {}, [(entry, False)]
        while stack:
            node, done = stack.pop()
            if done:
                self._last[node] = len(self._first)
                continue
            self._first[node] = len(self._first)
            stack.append((node, True))
            stack.extend((k, False) for k in kids.get(node, []))

    def dominates(self, a, b):
        return a in self._first and b in self._first and \
            self._first[a] <= self._first[b] < self._last[a]


def _dominators(entry, succ, pred):
    """Iterative dominators (Cooper, Harvey and Kennedy), over nodes reachable from entry."""
    order, seen, stack = [], set(), [(entry, iter(succ.get(entry, [])))]
    seen.add(entry)
    while stack:  # reverse postorder via iterative DFS
        node, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            stack.pop()
            order.append(node)
        elif nxt not in seen:
            seen.add(nxt)
            stack.append((nxt, iter(succ.get(nxt, []))))
    order.reverse()
    index = {n: i for i, n in enumerate(order)}
    idom = {entry: entry}

    def intersect(a, b):
        while a != b:
            while index[a] > index[b]:
                a = idom[a]
            while index[b] > index[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for node in order[1:]:
            preds = [p for p in pred.get(node, []) if p in idom]
            if not preds:
                continue
            new = preds[0]
            for p in preds[1:]:
                new = intersect(p, new)
            if idom.get(node) != new:
                idom[node] = new
                changed = True
    return Dominators(entry, order, idom)


def iterate(path, part=0, parts=1):
    """The functions of an exported graph, one at a time (the file has one per line). With
    parts, only every parts-th function, so that several processes can share the work."""
    with open(path) as f:
        for number, line in enumerate(f):
            if number % parts == part and line.strip():
                method = Method(json.loads(line))
                method.number = number
                yield method


def load(path):
    return list(iterate(path))
