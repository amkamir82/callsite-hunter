"""What can go wrong at a finding: is the unchecked value used in a way that matters?

Deviance (rank.py) says how unusual a call is, not whether it hurts. A dropped status that nothing
depends on is unusual and harmless; an unchecked pointer that the next line follows is not. This
reads the function around the call and gives

  HIGH    the value is followed as a pointer, or used as an index, a size or a count of bytes
  MEDIUM  it is used in another way, or we can't tell
  LOW     nothing uses it, or the call only releases something

Like every doubt here it only moves a finding in the ranking; none is dropped.
"""

import re

from . import csyntax as cs
from . import shortread

HIGH, MEDIUM, LOW = "high", "medium", "low"

SIZED_RE = re.compile(r"alloc|mem(?:cpy|move|set|cmp)|strn|read|write|copy|skip|seek", re.I)


class Harm:
    """Judges the findings of one source tree; files are parsed once."""

    def __init__(self, src):
        self.src, self.trees = src, {}

    def of(self, finding):
        """(level, why) of a finding."""
        if cs.is_release(finding["callee"]):
            return LOW, "the call only releases something"
        if finding.get("type") != "I":
            return MEDIUM, ""
        if any(p.startswith(shortread.RULE) for p in finding.get("patterns", [])):
            return HIGH, "old memory content is used when the read comes up short"
        call, body = self._call(finding)
        if call is None:
            return MEDIUM, ""
        places = values_of(call)
        if not places:
            return (LOW, "nothing uses the result") if finding["status"] == "ignored" else (MEDIUM, "")
        uses = [u for place in places for u in uses_until_replaced(call, body, place)]
        for use in uses:
            way = dangerous_use(use)
            if way:
                return HIGH, f"`{cs.bare(use)}` is {way} in line {cs.line(use)}"
        if not uses and all(re.fullmatch(r"\w+", p) for p in places):
            return LOW, "nothing uses the value afterwards"
        return MEDIUM, ""

    def _call(self, finding):
        file = finding["file"]
        if file not in self.trees:
            path = self.src / file
            code = path.read_text(errors="replace") if path.is_file() else ""
            self.trees[file] = list(shortread.functions(cs.parse(code)))
        for _, _, _, node in self.trees[file]:
            if cs.line(node) <= (finding["line"] or 0) <= node.end_point[0] + 1:
                body = node.child_by_field_name("body")
                for call in cs.calls(body):
                    if cs.line(call) <= finding["line"] <= call.end_point[0] + 1 and \
                            cs.callee_name(call) == finding["callee"]:
                        return call, body
        return None, None


def values_of(call):
    """Where the call leaves its values: the variable its result goes to and its `&x` arguments."""
    places = [cs.bare(cs.strip(a).child_by_field_name("argument")) for a in cs.argument_nodes(call)
              if cs.strip(a).type == "pointer_expression" and cs.text(cs.strip(a)).startswith("&")]
    node = call.parent
    while node is not None and node.type in ("cast_expression", "parenthesized_expression"):
        node = node.parent
    if node is not None and node.type in ("assignment_expression", "init_declarator"):
        places += [a.target for a in cs.assignments(node) if a.node == node]
    return places


def uses_until_replaced(call, body, place):
    """Uses of the place after the call, up to where it gets a new value."""
    for use in shortread.names_after(call, body, place):
        parent = use.parent
        if parent.type == "assignment_expression" and parent.child_by_field_name("left") == use \
                and cs.text(parent.child_by_field_name("operator")) == "=":
            return
        outer = next((p for p in cs.ancestors(use) if p.type == "call_expression"), None)
        if outer is None or not cs.is_release(cs.callee_name(outer)):
            yield use


def dangerous_use(use):
    """How the value is used when a wrong one can reach memory it shouldn't, else None."""
    node, parent = use, use.parent
    while parent.type in ("cast_expression", "parenthesized_expression") or \
            parent.type == "binary_expression" and \
            cs.text(parent.child_by_field_name("operator")) in ("+", "-", "*", "<<"):
        node, parent = parent, parent.parent
    if parent.type == "field_expression" and "->" in cs.text(parent)[node.end_byte - parent.start_byte:][:4]:
        return "followed as a pointer"
    if parent.type == "pointer_expression" and cs.text(parent).startswith("*"):
        return "followed as a pointer"
    if parent.type == "subscript_expression":
        base = parent.child_by_field_name("argument") == node
        return "followed as a pointer" if base else "used as an index"
    if parent.type == "subscript_argument_list":
        return "used as an index"
    if parent.type == "argument_list" and SIZED_RE.search(cs.callee_name(parent.parent) or ""):
        return f"given to `{cs.callee_name(parent.parent)}()`"
    return None
