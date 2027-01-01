"""A built-in rule that needs no CVE: a read that may come up short, and the buffer is used anyway.

`fread(buf, 1, n, f); parse(buf);` works on old stack or heap content when the file ends early.
The rule holds for every function that fills a buffer and returns how much it got: fread and the
like, and the project's own readers, found by their parameters and name. A call breaks it when

  - nothing looks at the returned count,
  - the buffer got no value before, and
  - the buffer is read afterwards, or handed back to the caller.

It works on the source alone: no build and no graph.
"""

import re
from collections import namedtuple

from . import csyntax as cs

RULE = "SHORT-READ"

Reader = namedtuple("Reader", "name buffer parameters")  # buffer: index of the argument it fills
LIBRARY_READERS = {r.name: r for r in (Reader("fread", 0, 4), Reader("read", 1, 3), Reader("pread", 1, 4),
                                       Reader("recv", 1, 4), Reader("gzread", 1, 3))}

WORDS_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
READ_WORDS = {"read", "fread", "get", "recv", "receive", "load", "fetch", "input"}
OTHER_WORDS = {"write", "fwrite", "put", "print", "printf", "seek", "copy", "cpy", "cat", "format", "set"}
BYTES_RE = re.compile(r"^(?:unsigned|signed|void|char|uint8_t|u?int8|\w*BYTE|byte|Bytef?|u_?char)+\*+$")
SIZE_RE = re.compile(r"\b(?:s?size_t|off_t|int|long|unsigned|u?int\d+_t|\w*(?:size|count|len)\w*)\b",
                     re.I)
CLEARING_RE = re.compile(r"memset|bzero|(?:zero|reset|clear)\w*mem|mem\w*(?:zero|clear)", re.I)
ZEROED_RE = re.compile(r"calloc|zalloc|alloc\w*zero", re.I)
END_TEST_RE = re.compile(r"eof|error", re.I)


# ---------------------------------------------------------------- source

def prepare(code):
    """The code without what sits in `#if 0`; lines keep their numbers."""
    lines, dead, depth = code.split("\n"), None, 0
    for i, line in enumerate(lines):
        directive = re.match(r"\s*#\s*(if\w*|el\w+|endif)\b\s*(\S*)", line)
        if directive:
            word, value = directive.groups()
            if word.startswith("if"):
                depth += 1
                if dead is None and word == "if" and value == "0":
                    dead = depth
            elif depth == dead and word != "endif":
                dead = None
            elif word == "endif":
                dead = None if depth == dead else dead
                depth -= 1
        elif dead is not None:
            lines[i] = ""
    return "\n".join(lines)


def switches(code):
    """line -> the `#if` conditions around it."""
    found, stack = {}, []
    for number, line in enumerate(code.split("\n"), 1):
        directive = re.match(r"\s*#\s*(if\w*|el\w+|endif)\b\s*(.*)", line)
        if directive:
            word, condition = directive.groups()
            if word.startswith("if"):
                stack.append(f"{word} {condition}".strip())
            elif word == "endif" and stack:
                stack.pop()
            elif stack:
                stack[-1] = condition if word.startswith("elif") else f"else of: {stack[-1]}"
        found[number] = list(stack)
    return found


def functions(root):
    """(name, parameter declarations, text before the name, definition) of every function."""
    for node in cs.walk(root):
        if node.type != "function_definition" or node.child_by_field_name("body") is None:
            continue
        declarator = node.child_by_field_name("declarator")
        while declarator is not None and declarator.type != "function_declarator":
            declarator = declarator.child_by_field_name("declarator")
        if declarator is None:
            continue
        name = cs.text(declarator.child_by_field_name("declarator")).split("::")[-1]
        parameters = [p for p in declarator.child_by_field_name("parameters").named_children
                      if p.type == "parameter_declaration"]
        yield name, parameters, cs.text(node)[:declarator.start_byte - node.start_byte], node


def declared_name(declaration):
    node = declaration.child_by_field_name("declarator")
    while node is not None and node.child_by_field_name("declarator") is not None:
        node = node.child_by_field_name("declarator")
    return cs.text(node).strip("*& ") if node is not None else ""


def as_reader(name, parameters, before):
    """The Reader a function definition is, or None. A reader takes one byte buffer it may
    write, a size and something to read from, and returns a number. What it reads from moves
    on, so it isn't const: a function that parses text in memory is no reader."""
    words = {w.lower() for w in WORDS_RE.findall(name)}
    if not words & READ_WORDS or words & OTHER_WORDS or "*" in before or re.search(r"\bvoid\b", before):
        return None
    texts = [cs.text(p) for p in parameters]
    types = [re.sub(rf"\b{re.escape(declared_name(p))}\b(?=\W*$)", "", t) if declared_name(p) else t
             for p, t in zip(parameters, texts, strict=True)]
    buffers = [i for i, t in enumerate(types) if BYTES_RE.match(re.sub(r"\s+|\[\w*\]", "", t))]
    sizes = [t for t in types if "*" not in t and SIZE_RE.search(t)]
    sources = [i for i, t in enumerate(types) if "*" in t and "const" not in t and i not in buffers]
    if len(buffers) != 1 or not sizes or not sources:
        return None
    return Reader(name, buffers[0], len(parameters))


# ---------------------------------------------------------------- one call

def check(call, reader, body, parameters):
    """(verdict, status, detail) for one call of a reader."""
    if count_is_looked_at(call, body):
        return "ok", "checked", ""
    buffer = cs.argument_nodes(call)[reader.buffer]
    target = cs.strip(buffer)
    while target.type in ("pointer_expression", "subscript_expression", "binary_expression"):
        target = cs.strip(target.child_by_field_name("argument") or target.child_by_field_name("left")
                          or target.children[0])  # `&x`, `buf + n` and `buf[n]` fill x and buf
    place = cs.bare(target)
    root = re.match(r"\w+", place)
    if root is None:
        return "skip", "unknown-buffer", "can't tell which buffer is filled"
    if has_value_before(call, body, buffer, place, root.group()):
        return "skip", "initialised", f"`{place}` has a value before the read"
    use = next(later_uses(call, body, place), None)
    handed_back = root.group() in parameters
    if use is None and not handed_back:
        return "skip", "not-used", f"`{place}` is not read after the call"
    where = f"used in line {cs.line(use)}" if use is not None else "handed back to the caller"
    detail = f"the count is not checked, and `{place}` is {where} even if the read came up short"
    test = end_test_after(call, body)
    if test:
        return "weak", "end-tested", f"{detail}; `{test}` is tested later"
    return "finding", "short-read", detail


def count_is_looked_at(call, body):
    """Is the returned count tested, used or passed on? Adding it up (`offset += fread(...)`)
    alone is not looking at it."""
    parent = call.parent
    while parent.type == "cast_expression" or \
            parent.type == "parenthesized_expression" and not cs.is_statement(parent.parent):
        parent = parent.parent
    if parent.type == "expression_statement":
        return False
    store = next((a for a in cs.assignments(body) if a.node == parent and a.value is not None), None)
    return store is None or any(not adds_up(use) for use in names_after(call, body, store.target))


def adds_up(use):
    """`total += n`, `n += more`: a running sum nobody has tested yet."""
    parent = use.parent
    return parent.type == "assignment_expression" and \
        cs.text(parent.child_by_field_name("operator")) in ("+=", "-=", "=") and \
        (parent.child_by_field_name("left") == use or cs.text(parent.child_by_field_name("operator")) != "=")


def names_after(call, body, place):
    return (n for n in cs.walk(body) if n.start_byte >= call.end_byte
            and n.type in ("identifier", "field_expression", "pointer_expression", "subscript_expression")
            and cs.bare(n) == place)


def has_value_before(call, body, buffer, place, root):
    """Was the buffer cleared or given a value before the read? A plain `p = malloc(n)` gives
    the pointer a value, not the buffer; `x = 0; read(f, &x, 4)` does give x one."""
    names, by_address = {place, root, "&" + place, "&" + root}, cs.strip(buffer).type == "pointer_expression"
    for a in cs.assignments(body):
        if a.node.start_byte < call.start_byte and a.value is not None and a.target.split("[")[0] in names:
            zeroed = a.call is not None and ZEROED_RE.search(cs.callee_name(a.call) or "")
            if zeroed or a.value.type == "initializer_list" or by_address and a.target == place:
                return True
    return any(c.start_byte < call.start_byte and CLEARING_RE.search(cs.callee_name(c) or "")
               and cs.argument_nodes(c) and cs.bare(cs.argument_nodes(c)[0]) in names for c in cs.calls(body))


def later_uses(call, body, place):
    """Where the buffer's content is used after the call: not where it is freed, cleared,
    given a new value or filled again."""
    for use in names_after(call, body, place):
        inside = next((p for p in cs.ancestors(use) if p.type == "call_expression"), None)
        name = (cs.callee_name(inside) or "") if inside is not None else ""
        if cs.is_release(name) or CLEARING_RE.search(name):
            continue
        parent = use.parent
        if parent.type == "assignment_expression" and parent.child_by_field_name("left") == use:
            continue
        if any(p.type == "sizeof_expression" for p in cs.ancestors(use)):
            continue
        yield use


def end_test_after(call, body):
    """A test such as `feof(f)` or `HitError(f)` on something the read used, after the call."""
    given = {cs.bare(a) for a in cs.argument_nodes(call)}
    for condition, _ in cs.conditions(body):
        for c in cs.calls(condition):
            if c.start_byte > call.end_byte and END_TEST_RE.search(cs.callee_name(c) or "") \
                    and given & {cs.bare(a) for a in cs.argument_nodes(c)}:
                return cs.text(c)
    return None


# ---------------------------------------------------------------- a source tree

def scan(src):
    """Every call of a reader in the source tree, as rows for sites.json."""
    trees, readers = [], dict(LIBRARY_READERS)
    for path in sorted(src.rglob("*")):
        if path.suffix.lower() in cs.SOURCE_SUFFIXES and path.is_file():
            code = prepare(path.read_text(errors="replace"))
            defined = list(functions(cs.parse(code)))
            trees.append((path.relative_to(src).as_posix(), code, defined))
            for name, parameters, before, _ in defined:
                reader = as_reader(name, parameters, before)
                if reader and name not in LIBRARY_READERS:
                    readers[name] = reader
    rows = []
    for file, code, defined in trees:
        around = None
        for function, parameters, _, node in defined:
            body, names = node.child_by_field_name("body"), {declared_name(p) for p in parameters}
            for call in cs.calls(body):
                reader = readers.get(cs.callee_name(call))
                if reader is None or call.child_by_field_name("function").type != "identifier" \
                        or len(cs.argument_nodes(call)) != reader.parameters:
                    continue
                verdict, status, detail = check(call, reader, body, names)
                around = around or switches(code)
                built = around[cs.line(call)]
                rows.append({"pattern": f"{RULE}:{reader.name}", "cve": None, "type": "I",
                             "callee": reader.name, "file": file, "line": cs.line(call),
                             "function": function, "code": cs.text(call), "learned_from": False,
                             "verdict": verdict, "status": status, "detail": detail,
                             **({"built_if": built} if built else {})})
    return rows
