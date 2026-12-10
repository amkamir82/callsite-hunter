"""Stage 5: put a probe at each finding's call site, in a copy of the source.

A probe records that the call ran (reach) and whether the condition the CVE fix guards
against happened there (hit):

  return value    `read_block(b, 16, f)` in `if (read_block(b, 16, f) < 0)` becomes
                  `({ __typeof__(read_block(b, 16, f)) csh_r = (read_block(b, 16, f));
                      csh_reach(1); if ((csh_r != 16) && !(csh_r < 0)) csh_hit(1); csh_r; })`
                  The fix compared with the size; the code's own check (`< 0`) is left out, so
                  a hit is a value the code lets through.
  output argument after the call, the fix's condition on the written value (`n > 256`)
  size arithmetic `w * h * 4` is evaluated once into temporaries and the product is checked
                  for overflow of its type, or a negative factor
  other arguments reach only; sanitizers judge what follows

The call is evaluated exactly once (typeof doesn't evaluate), so behaviour is unchanged.
The hit is an ordinary `if`, so the fuzzer sees it as a new branch and keeps such inputs.
"""

import re
from pathlib import Path

from . import csyntax
from .match import CONVERSION_RE, SCANF_FAMILY

PROBE_HEADER = Path(__file__).with_name("fuzz") / "csh_probe.h"
SIDE_EFFECTS = {"assignment_expression", "update_expression", "call_expression"}


class ProbeError(Exception):
    pass


def find_call(root, line, callee, code):
    """The call node at this line: same callee, preferring the same text."""
    found = [c for c in csyntax.calls(root)
             if callee in (csyntax.callee(c), csyntax.callee_name(c))  # f(...), (*p->f)(...)
             and c.start_point[0] + 1 <= line <= c.end_point[0] + 1]
    if not found:
        raise ProbeError(f"no call of {callee} at line {line}")
    same = [c for c in found if csyntax.norm(csyntax.text(c)) == csyntax.norm(code)]
    return (same or found)[0]


def has_side_effects(node):
    return any(n.type in SIDE_EFFECTS for n in csyntax.walk(node))


# ---------------------------------------------------------------- probes for one site

def return_probe(call, pattern, site, pid):
    """The fix's condition on the return value, minus the site's own check."""
    check = pattern["check"]
    op, compared = check.get("operator"), check.get("compared_to")
    if csyntax.callee(call) in SCANF_FAMILY:
        expected = _scanf_conversions(call)
        danger = f"csh_r != {expected}" if expected is not None else None
    elif compared is None:
        danger = "!csh_r" if op == "!" else None
    elif compared["kind"] == "argument":
        args = csyntax.argument_nodes(call)
        if compared["index"] >= len(args) or has_side_effects(args[compared["index"]]):
            danger = None
        else:
            danger = f"csh_r {op} ({csyntax.text(args[compared['index']])})"
    elif _visible(call, compared["text"]):
        danger = f"csh_r {op} ({compared['text']})"
    else:  # the fix compared with a variable of its own function, which this one lacks
        danger = None
    own = _own_check(call, site)
    condition = f"({danger}) && !({own})" if danger and own else danger
    return _wrap_call(call, pid, condition), condition


def output_probe(call, pattern, pid):
    check = pattern["check"]
    index = check["value"]["index"]
    args = csyntax.argument_nodes(call)
    if (index >= len(args) or check.get("compared_to") is None or not check.get("operator")
            or not _visible(call, check["compared_to"]["text"])):
        return _wrap_call(call, pid, None), None
    arg = csyntax.text(args[index]).strip()
    while arg.startswith("(") and ")" in arg and not arg.startswith("(&"):  # (int *)&ch -> &ch
        arg = arg[arg.index(")") + 1:].strip()
    value = arg[1:] if arg.startswith("&") else f"*({arg})"
    condition = f"({value}) {check['operator']} ({check['compared_to']['text']})"
    return _wrap_call(call, pid, condition), condition


def size_probe(arg, pid):
    """Overflow check of the biggest product in a size argument. Returns (start, end, text)."""
    product = _largest_product(arg)
    if product is None or any(has_side_effects(f) and not _pure_call(f) for f in _factors(product)):
        return None, None
    factors = _factors(product)
    temps = [f"csh_f{i}" for i in range(len(factors))]
    decls = " ".join(f"__typeof__({csyntax.text(f)}) {t} = ({csyntax.text(f)});"
                     for f, t in zip(factors, temps, strict=True))
    rebuilt = " * ".join(temps)
    args = ", ".join(f"(long long)({t})" for t in temps)
    condition = f"product of {', '.join(csyntax.text(f) for f in factors)} overflows"
    code = (f"__extension__({{ {decls} csh_reach({pid}); "
            f"if (csh_mul_overflows(sizeof({rebuilt}), (__typeof__({rebuilt}))-1 < 0, {len(temps)}, {args})) "
            f"csh_hit({pid}); {rebuilt}; }})")
    return (product.start_byte, product.end_byte, code), condition


# ---------------------------------------------------------------- the file

def instrument(path, sites):
    """Rewrite one source file. sites: [(probe id, finding, pattern)]. Returns probe records."""
    source = path.read_bytes()
    root = csyntax.parse(source.decode(errors="replace"))
    edits, records = [], []
    for pid, site, pattern in sites:
        record = {"id": pid, "file": site["file"], "line": site["line"], "code": site["code"]}
        try:
            call = find_call(root, site["line"], site["callee"], site["code"])
        except ProbeError as e:
            records.append({**record, "kind": "none", "error": str(e)})
            continue
        if pattern["type"] == "I" and pattern["check"]["value"]["kind"] == "return":
            code, condition = return_probe(call, pattern, site, pid)
            edits.append((call.start_byte, call.end_byte, code))
            kind = "return"
        elif pattern["type"] == "I":
            code, condition = output_probe(call, pattern, pid)
            edits.append((call.start_byte, call.end_byte, code))
            kind = "output"
        else:
            kind, condition = "reach", None
            args = csyntax.argument_nodes(call)
            for crit in pattern.get("critical_args", []):
                if "*" in crit.get("shape", []) and crit["index"] < len(args):
                    edit, condition = size_probe(args[crit["index"]], pid)
                    if edit:
                        edits.append(edit)
                        kind = "size-overflow"
                        break
            if kind == "reach":
                edits.append((call.start_byte, call.end_byte,
                              f"(csh_reach({pid}), {csyntax.text(call)})"))
        records.append({**record, "kind": kind, "condition": condition})
    edits.sort(reverse=True)
    for (_, end, _), (next_start, _, _) in zip(edits[1:], edits[:-1], strict=True):
        if end > next_start:
            raise ProbeError(f"{path}: two probes overlap at byte {next_start}")
    text = source
    for start, end, code in edits:
        text = text[:start] + code.encode() + text[end:]
    # keep the original line numbers in compiler and sanitizer messages
    header = f'#include "{PROBE_HEADER.name}"\n#line 1\n'.encode()
    path.write_bytes(header + text)
    (path.parent / PROBE_HEADER.name).write_bytes(PROBE_HEADER.read_bytes())
    return records


# ---------------------------------------------------------------- helpers

def _visible(call, expression):
    """Whether every name in expression can be used at the call: the enclosing function uses
    it, a file-scope declaration before the function declares it, or it is a constant macro
    (UPPER_CASE). Parameter names of prototypes and other functions' locals do not count."""
    function = call
    while function.parent is not None and function.type != "function_definition":
        function = function.parent
    # identifiers the function itself uses: not words in comments, strings or `s->field` names
    used = {csyntax.text(n) for n in csyntax.walk(function) if n.type == "identifier"}
    declared = set()
    for node in function.parent.children if function.parent is not None else []:
        if node.end_byte <= function.start_byte and node.type != "function_definition":
            declared |= _declared_names(node)
    for name in set(re.findall(r"\b[A-Za-z_]\w*\b", expression)):
        if not (name.isupper() or name in declared or name in used):
            return False
    return True


def _declared_names(node):
    """Names a file-scope node declares: variables, functions, macros (not parameters)."""
    if node.type in ("preproc_def", "preproc_function_def"):
        name = node.child_by_field_name("name")
        return {csyntax.text(name)} if name is not None else set()
    if node.type.startswith("preproc_"):  # #if blocks: what they declare inside
        return {n for child in node.children for n in _declared_names(child)}
    names = set()
    for declarator in node.children_by_field_name("declarator"):
        while declarator is not None and declarator.type != "identifier":
            declarator = declarator.child_by_field_name("declarator")
        if declarator is not None:
            names.add(csyntax.text(declarator))
    return names


def _wrap_call(call, pid, condition):
    c = csyntax.text(call)
    hit = f"if ({condition}) csh_hit({pid}); " if condition else ""
    return f"__extension__({{ __typeof__({c}) csh_r = ({c}); csh_reach({pid}); {hit}csh_r; }})"


def _own_check(call, site):
    """The site's own condition on the call, rewritten on csh_r, if it is a simple one."""
    check = site.get("check") or {}
    condition, code = check.get("condition"), csyntax.text(call)
    if not condition or csyntax.norm(code) not in csyntax.norm(condition):
        return None
    own = _replace_ignoring_space(condition, code, "csh_r")
    node = csyntax.parse(f"int x = ({own});")
    if own is None or has_side_effects(node):
        return None
    return own


def _replace_ignoring_space(text, old, new):
    pattern = r"\s*".join(re.escape(ch) for ch in re.sub(r"\s+", "", old))
    out, count = re.subn(pattern, new, text, count=1)
    return out if count else None


def _scanf_conversions(call):
    args = csyntax.argument_nodes(call)
    fmt_index = 0 if csyntax.callee(call) in ("scanf", "vscanf") else 1
    if fmt_index >= len(args) or args[fmt_index].type != "string_literal":
        return None
    fmt = csyntax.text(args[fmt_index]).replace("%%", "")
    return sum(1 for star, _ in CONVERSION_RE.findall(fmt) if not star)


def _strip_parens(node):
    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
    return node


def _is_product(node):
    node = _strip_parens(node)
    return node.type == "binary_expression" and csyntax.text(node.child_by_field_name("operator")) == "*"


def _factors(product):
    node = _strip_parens(product)
    if not _is_product(node):
        return [node]
    return _factors(node.child_by_field_name("left")) + _factors(node.child_by_field_name("right"))


def _largest_product(arg):
    products = [n for n in csyntax.walk(arg) if _is_product(n)]
    return max(products, key=lambda n: n.end_byte - n.start_byte) if products else None


def _pure_call(node):
    """Calls that only read: accessor macros such as gdImageSX(im)."""
    return node.type == "call_expression" and not any(
        n.type in ("assignment_expression", "update_expression") for n in csyntax.walk(node))
