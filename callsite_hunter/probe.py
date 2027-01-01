"""Stage 5: put a probe at each finding's call site, in a copy of the source.

A probe records that the call was started (reach) and, for each pattern of the finding, whether
the failure the CVE fix guards against happened there (hit):

  return value    `read_block(b, 16, f)` in `if (read_block(b, 16, f) < 0) return;` becomes
                  `({ csh_reach(1); __typeof__(read_block(b, 16, f)) csh_r = (read_block(b, 16, f));
                      if ((csh_r != 16) && !(csh_r < 0)) csh_hit(1, 0); csh_r; })`
                  The fix compared with the size; what the code itself rejects (`< 0`) is left
                  out, so a hit is a value the code lets through.
  output argument after the call, the fix's condition on the written value (`n > 256`)
  argument        before the call, the fix's condition on an argument (`guard.requires`)
  size arithmetic `w * h * 4` is evaluated once into temporaries; a hit is a product that
                  overflows its type, has a negative factor, or changes when it is afterwards
                  cut to a smaller type
  anything else   reach only: the record says why there is no condition

A condition is only used when it is known to describe the failure and compares with values that
certainly exist at the call (see failure_test and _missing). No condition is better than a wrong
one: its verdict is `reached-untested`, not a claim about the call.

The call is evaluated exactly once (typeof doesn't evaluate), so behaviour is unchanged.
The hit is an ordinary `if`, so the fuzzer sees it as a new branch and keeps such inputs.

With a failure value for a site (`faults`), its call can also be told to report that failure
once instead of running: see CSH_FAULT in fuzz/csh_probe.h and verify.inject.
"""

import re
from pathlib import Path

from . import csyntax
from .match import CONVERSION_RE, SCANF_FAMILY

PROBE_HEADER = Path(__file__).with_name("fuzz") / "csh_probe.h"
MAX_CONDITIONS = 16  # CSH_MAX_CONDITIONS
SIDE_EFFECTS = {"assignment_expression", "update_expression", "call_expression"}
FLIPPED = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
COMPARISONS = {"==", "!=", "<", "<=", ">", ">="}
LEAVING = {"return_statement", "goto_statement", "break_statement", "continue_statement"}
LOOPS = {"while_statement", "do_statement", "for_statement"}
FLOATING_RE = re.compile(r"\b(float|double)\b|\b\d+\.\d*|\.\d+")
# Parameter types an argument may be cut to. Only standard names: a project's typedef may not
# be visible at the call.
INTEGER_TYPES = {"char", "signedchar", "unsignedchar", "short", "shortint", "unsignedshort",
                 "int", "unsigned", "unsignedint", "long", "longint", "unsignedlong", "longlong",
                 "unsignedlonglong"}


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


# ---------------------------------------------------------------- what the fix calls a failure

def failure_test(check):
    """The fix's check as (operator, compared_to, None), with the checked value on the left and
    true when the call failed; or (None, None, why not).

    Patterns with a `polarity` are stored that way. Older ones keep the operator as written in
    the fix, so its direction is read from the condition's text, and whether it describes the
    failure from what its branch does."""
    op, compared = check.get("operator"), check.get("compared_to")
    if op not in COMPARISONS | {"!", "truth"} or (op in COMPARISONS and not compared):
        return None, None, "the pattern has no simple condition"
    if check.get("polarity"):
        return op, compared, None
    branch = check.get("on_failure") or {}
    if not branch.get("exit") and not csyntax.EXIT_CALLS.intersection(branch.get("calls") or ()):
        return None, None, "the pattern does not say whether its condition means failure or success"
    if op in FLIPPED:
        side = _side(check.get("condition") or "", op, compared.get("text") or "")
        if side is None:
            return None, None, "the pattern does not say which side of the comparison was checked"
        op = FLIPPED[op] if side == "left" else op
    return op, compared, None


def _side(condition, op, other):
    """On which side of `op` the condition has the text the value is compared with."""
    for node in csyntax.walk(csyntax.parse(f"int x = ({condition});")):
        if node.type == "binary_expression" and csyntax.text(node.child_by_field_name("operator")) == op:
            for side in ("left", "right"):
                if _same_code(node.child_by_field_name(side), other):
                    return side
    return None


def _same_code(node, code):
    return csyntax.norm(csyntax.text(node)).strip("()") == csyntax.norm(code).strip("()")


# ---------------------------------------------------------------- conditions of one pattern

def return_condition(call, pattern, site):
    """The fix's condition on the return value, minus what the site itself rejects."""
    if csyntax.callee(call) in SCANF_FAMILY:
        expected = _scanf_conversions(call)
        if expected is None:
            return _untested("return", "the format is not a plain string")
        danger, assumes = f"csh_r != {expected}", []
    else:
        op, compared, reason = failure_test(pattern["check"])
        if reason:
            return _untested("return", reason)
        if op in ("!", "truth"):
            danger, assumes = "!csh_r" if op == "!" else "csh_r", []
        else:
            other, assumes, reason = _operand(call, compared, pattern, site)
            if reason:
                return _untested("return", reason)
            danger = f"csh_r {op} ({other})"
    own = _own_check(call)
    return _tested("return", f"({danger}) && !({own})" if own else danger, assumes, own)


def output_condition(call, pattern, site):
    """The fix's condition on what the call wrote through an argument."""
    index = pattern["check"]["value"]["index"]
    args = csyntax.argument_nodes(call)
    op, compared, reason = failure_test(pattern["check"])
    if reason or index >= len(args):
        return _untested("output", reason or "the call has fewer arguments than the fixed one")
    if has_side_effects(args[index]):
        return _untested("output", "the output argument has side effects")
    target = output_target(args[index])
    value = target if target else f"*({_flat(args[index])})"
    if op in ("!", "truth"):
        danger, assumes = f"{'!' if op == '!' else ''}({value})", []
    else:
        other, assumes, reason = _operand(call, compared, pattern, site)
        if reason:
            return _untested("output", reason)
        danger = f"({value}) {op} ({other})"
    own = _own_check(call)  # a call the code sees fail need not have written anything
    if own is None:
        assumes = [*assumes, f"the call wrote `{value}`"]
    return _tested("output", f"({danger}) && !({own})" if own else danger, assumes, own)


def argument_condition(call, pattern, site):
    """The fix's conditions on arguments, from the pattern's `guard.requires`."""
    args, tests, assumes, reasons = csyntax.argument_nodes(call), [], [], []
    for need in (pattern.get("guard") or {}).get("requires") or []:
        bound, index = need.get("bound") or {}, need.get("index")
        if need.get("operator") not in COMPARISONS or index is None or index >= len(args):
            reasons.append("a required check is not a simple comparison of an argument")
            continue
        if has_side_effects(args[index]):
            reasons.append("the checked argument has side effects")
            continue
        other, assumed, reason = _operand(call, bound, pattern, site)
        if reason:
            reasons.append(reason)
            continue
        tests.append(f"({_flat(args[index])}) {need['operator']} ({other})")
        assumes += assumed
    if not tests:
        return _untested("reach", reasons[0] if reasons else
                         "the pattern does not say which argument values are wrong")
    return _tested("argument", " || ".join(tests), assumes)


def _tested(kind, condition, assumes=(), own=None):
    record = {"kind": kind, "condition": _flat_text(condition)}
    if assumes:
        record["assumes"] = list(assumes)
    if own:
        record["own_check"] = own
    return record


def _untested(kind, reason):
    return {"kind": kind, "condition": None, "reason": reason}


def _operand(call, compared, pattern, site):
    """The C text the fix compared with, at this call: (text, assumptions, why it can't be used)."""
    if compared.get("kind") == "argument":
        args, index = csyntax.argument_nodes(call), compared.get("index")
        if index is None or index >= len(args):
            return None, [], "the call has fewer arguments than the fixed one"
        if has_side_effects(args[index]):
            return None, [], f"argument {index + 1} has side effects"
        return _flat(args[index]), [], None
    expression = compared.get("text") or ""
    reason = _missing(call, expression)
    if reason:
        return None, [], reason
    assumes = []
    if not site.get("learned_from") and compared.get("kind") != "constant":
        function = _function(call)
        assumes = [f"`{name}` means the same here as in the fixed function"
                   for name in sorted(_names(expression)) if _declaration(function, name) is not None]
    return expression, assumes, None


# ---------------------------------------------------------------- size arithmetic

def size_edits(call, arg, pid, conditions, parameter_type=None):
    """Checks for the biggest product in a size argument: does it overflow, or change when it is
    cut to a smaller type afterwards, by a cast, an assignment or the parameter's type? Returns
    ([(node, wrap)], description) or (None, why not)."""
    product = _largest_product(arg)
    if product is None:
        return None, "the argument has no product here"
    factors = _factors(product)
    if any(has_side_effects(f) and not _pure_call(f) for f in factors):
        return None, "a factor has side effects"
    declared = [_declaration(_function(call), name) for f in factors for name in _names(csyntax.text(f))]
    if FLOATING_RE.search(re.sub(r"sizeof\s*\([^)]*\)", "", csyntax.text(product))) or any(
            FLOATING_RE.search(csyntax.text(d.child_by_field_name("type"))) for d in declared if d):
        return None, "the product is computed in floating point"
    hits = " ".join(f"csh_hit({pid}, {k});" for k in conditions)

    def check_product(render):
        temps = [f"csh_f{i}" for i in range(len(factors))]
        decls = " ".join(f"__typeof__({_flat(f)}) {t} = ({render(f)});"
                         for f, t in zip(factors, temps, strict=True))
        rebuilt = " * ".join(temps)
        values = ", ".join(f"(long long)({t})" for t in temps)
        return _keep_lines(product, f"__extension__({{ {decls} if (csh_mul_overflows(sizeof({rebuilt}), "
                           f"(__typeof__({rebuilt}))-1 < 0, {len(temps)}, {values})) {{ {hits} }} "
                           f"{rebuilt}; }})")

    edits, cuts = [(product, check_product)], []
    node = product
    while node != arg:
        node = node.parent
        cut = _cut(node)
        if cut:
            type_text, operand, prefix = cut
            edits.append((node, _check_cut(node, operand, type_text, prefix, hits)))
            cuts.append(type_text)
        elif node.type == "call_expression":
            break  # its result is another value
    if parameter_type and csyntax.norm(parameter_type) in INTEGER_TYPES and node == arg:
        edits.append((arg, _check_cut(arg, arg, parameter_type, None, hits)))
        cuts.append(parameter_type)
    what = f"product of {', '.join(_flat(f) for f in factors)} overflows or has a negative factor"
    if cuts:
        what += f", or changes when converted to {' or '.join(dict.fromkeys(cuts))}"
    return edits, what


def _cut(node):
    """(type, converted node, how to convert it) if the node converts its operand to a type."""
    if node.type == "cast_expression":
        type_text, value = csyntax.text(node.child_by_field_name("type")), node.child_by_field_name("value")
        return type_text, value, f"({type_text})"
    if node.type == "call_expression" and csyntax.is_cast_call(node):  # (size_type)(x)
        name = csyntax.text(node.child_by_field_name("function").named_children[0])
        args = csyntax.argument_nodes(node)
        return (name, args[0], f"({name})") if len(args) == 1 else None
    if node.type == "assignment_expression" and csyntax.text(node.child_by_field_name("operator")) == "=":
        left = _flat(node.child_by_field_name("left"))
        if not has_side_effects(node.child_by_field_name("left")):
            return f"__typeof__({left})", node.child_by_field_name("right"), f"{left} ="
    return None


def _check_cut(node, operand, type_text, prefix, hits):
    def wrap(render):
        return _keep_lines(node, f"__extension__({{ __typeof__({_flat(operand)}) csh_v = ({render(operand)});"
                           f" if (csh_cut({type_text}, csh_v)) {{ {hits} }} {prefix or ''} csh_v; }})")
    return wrap


# ---------------------------------------------------------------- the file

def instrument(path, sites, signatures=None, faults=None):
    """Rewrite one source file. Returns a probe record per site.

    sites: [(finding number, finding, its patterns)]
    signatures: {function: "type(type,type)"}, to know when an argument is cut to a parameter
    faults: {finding number: C expression its call can be told to return instead of running}
    """
    source = path.read_bytes()
    # an invalid byte becomes one character and stays one byte, so positions match the file
    root = csyntax.parse(source.decode(errors="surrogateescape"))
    edits, records = [], []
    for pid, site, patterns in sites:
        record = {"id": pid, "file": site["file"], "line": site["line"], "code": site["code"]}
        try:
            call = find_call(root, site["line"], site["callee"], site["code"])
            if any(n.type.startswith("preproc_") for n in csyntax.walk(call)):
                raise ProbeError("the call contains preprocessor directives")
        except ProbeError as e:
            records.append({**record, "kind": "none", "condition": None, "conditions": [], "error": str(e)})
            continue
        types = _parameter_types((signatures or {}).get(site["callee"], ""))
        conditions, size_checks = [], {}
        for pattern in patterns:
            conditions.append({"pattern": pattern.get("id"),
                               **_pattern_condition(call, pattern, site, size_checks, len(conditions))})
        tests = [(k, c["kind"], c["condition"]) for k, c in enumerate(conditions) if c["condition"]]
        for index, numbers in size_checks.items():
            found, what = size_edits(call, csyntax.argument_nodes(call)[index], pid, numbers,
                                     types[index] if index < len(types) else None)
            for k in numbers:
                sizes = conditions[k].setdefault("_sizes", [])
                sizes.append((what, found is not None))
            edits += found or []
        for c in conditions:
            _describe_sizes(c)
        edits.append((call, _wrap_call(call, pid, tests, (faults or {}).get(pid))))
        tested = [c for c in conditions if c["condition"]]
        records.append({**record, "kind": (tested or conditions or [{"kind": "reach"}])[0]["kind"],
                        "condition": "; ".join(dict.fromkeys(c["condition"] for c in tested)) or None,
                        "conditions": conditions})
    # keep the original line numbers in compiler and sanitizer messages
    header = f'#include "{PROBE_HEADER.name}"\n#line 1\n'.encode()
    path.write_bytes(header + _apply(source, edits).encode(errors="surrogateescape"))
    (path.parent / PROBE_HEADER.name).write_bytes(PROBE_HEADER.read_bytes())
    return records


def _pattern_condition(call, pattern, site, size_checks, number):
    """One pattern's condition. Size arithmetic is noted in size_checks {argument: [numbers]},
    because patterns that check the same argument share one edit."""
    if number >= MAX_CONDITIONS:
        return _untested("reach", f"only {MAX_CONDITIONS} conditions fit one probe")
    if pattern["type"] == "I":
        if pattern["check"]["value"]["kind"] == "return":
            return return_condition(call, pattern, site)
        return output_condition(call, pattern, site)
    args = csyntax.argument_nodes(call)
    for crit in pattern.get("critical_args", []):
        if "*" in crit.get("shape", []) and crit["index"] < len(args):
            size_checks.setdefault(crit["index"], []).append(number)
    return argument_condition(call, pattern, site)


def _describe_sizes(condition):
    """Merge the size checks of a pattern into its record."""
    sizes = condition.pop("_sizes", [])
    done = [what for what, ok in sizes if ok]
    if done:
        both = [condition["condition"]] if condition["condition"] else []
        condition.update(kind="size-overflow", condition=" || ".join([*both, *done]))
        condition.pop("reason", None)
    elif sizes and not condition["condition"]:
        condition["reason"] = sizes[0][0]


def _apply(source, edits):
    """The source with every (node, wrap) edit made. Edits may nest (a probed call inside another
    one, a product inside its call): wrap gets a function that renders a part of its node with
    the inner edits. On the same node, a later edit goes around the earlier ones."""
    ordered = sorted(enumerate(edits), key=lambda e: (e[1][0].start_byte, -e[1][0].end_byte, -e[0]))
    ordered = [e for _, e in ordered]

    def render(start, end, inside):
        out, position = [], start
        while inside:
            node, wrap = inside[0]
            inner = [e for e in inside[1:] if e[0].end_byte <= node.end_byte]
            inside = inside[1 + len(inner):]

            def part(n, inner=inner):
                return render(n.start_byte, n.end_byte, [
                    e for e in inner if n.start_byte <= e[0].start_byte and e[0].end_byte <= n.end_byte])

            out += [source[position:node.start_byte].decode(errors="surrogateescape"), wrap(part)]
            position = node.end_byte
        out.append(source[position:end].decode(errors="surrogateescape"))
        return "".join(out)

    return render(0, len(source), ordered)


def _wrap_call(call, pid, tests, fault):
    """The call with its reach marker and tests [(number, kind, C condition)]: those on arguments
    before it, those on results after it. With a fault, the call can report that value instead."""
    before = [f"csh_reach({pid})"] + [f"(({test}) ? csh_hit({pid}, {k}) : (void)0)"
                                      for k, kind, test in tests if kind == "argument"]
    after = " ".join(f"if ({test}) csh_hit({pid}, {k});" for k, kind, test in tests if kind != "argument")

    def wrap(render):
        code = render(call)
        if not after and fault is None:
            return f"({', '.join(before)}, {code})"
        start = "; ".join(before)
        if fault is None and _is_statement(call) and "csh_r" not in after:
            return f"__extension__({{ {start}; {code}; {after} }})"  # the call may return void
        type_text = f"__typeof__({_flat(call)})"
        if fault is not None:
            code = f"csh_fault({pid}) ? ({type_text})({fault}) : ({code})"
        return f"__extension__({{ {start}; {type_text} csh_r = ({code}); {after} csh_r; }})"
    return wrap


# ---------------------------------------------------------------- the site around the call

def describe(root, site, outputs=()):
    """What connects an error to this call, for verify.connection: the lines of the call and its
    function, and the names that hold its results: where its value is stored, and what it writes
    through the arguments numbered in outputs."""
    call = find_call(root, site["line"], site["callee"], site["code"])
    function = _function(call)
    results = set()
    stored = _stored_in(call)
    if stored:
        results.add(stored)
    for index, arg in enumerate(csyntax.argument_nodes(call)):
        if index in outputs:
            results.add(csyntax.norm(output_target(arg) or csyntax.text(_strip_casts(arg))))
    return {"call": [csyntax.line(call), call.end_point[0] + 1],
            "function": [csyntax.line(function), function.end_point[0] + 1], "results": sorted(results)}


def output_target(arg):
    """`(int *)&n` -> `n`; None when the argument is not an address taken here."""
    arg = _strip_casts(arg)
    if arg.type == "pointer_expression" and csyntax.text(arg).startswith("&"):
        return csyntax.text(arg.child_by_field_name("argument"))
    return None


def _strip_casts(node):
    while True:
        node = _strip_parens(node)
        if node.type != "cast_expression":
            return node
        node = node.child_by_field_name("value")


def _stored_in(call):
    """The variable or field the call's value is stored in (normalized), or None."""
    node = call
    while node.parent is not None:
        parent = node.parent
        if parent.type == "assignment_expression" and parent.child_by_field_name("right") == node:
            return csyntax.norm(csyntax.text(parent.child_by_field_name("left")))
        if parent.type == "init_declarator":
            return _declared_name(parent)
        if parent.type not in ("parenthesized_expression", "cast_expression"):
            return None
        node = parent
    return None


def _is_statement(call):
    return call.parent is not None and call.parent.type == "expression_statement"


def _own_check(call):
    """What the code itself treats as a failure of this call, as a condition on csh_r, or None:
    the call is tested by a condition whose failing side leaves (`if (f() < 0) return;`,
    `while (f() > 0)`), or its variable is, before any other use (`r = f(); if (!r) goto end;`)."""
    for cond, statement in csyntax.conditions(_function(call)):
        if cond.start_byte <= call.start_byte and call.end_byte <= cond.end_byte:
            if not csyntax.checked_directly(call, cond):
                return None
            value = call  # or the assignment around it: `(r = f()) < 0`
            while value.parent != cond and value.parent.type in ("parenthesized_expression",
                                                                 "assignment_expression"):
                value = value.parent
            return _rejected(value, cond, statement)
    name = _stored_in(call)
    statement = csyntax.enclosing_statement(call)
    if name is None or statement is None:
        return None
    following = statement.next_named_sibling
    while following is not None:
        if following.type == "if_statement":
            cond = following.child_by_field_name("condition")
            uses = occurrences(cond, name)
            if uses:
                return _rejected(uses[0], cond, following)
        if occurrences(following, name) or following.type in LEAVING:
            return None
        following = following.next_named_sibling
    return None


def occurrences(node, name):
    """Where the code uses a variable or field (normalized name), `p` in `p[0]` included."""
    return [n for n in csyntax.walk(node) if n.type in csyntax.TERM_TYPES
            and csyntax.norm(csyntax.text(n)) == name]


def _rejected(value, cond, statement):
    """The part of a condition that tests only this value, as a test on csh_r that is true when
    the code leaves because of it."""
    part, joins = value, set()
    while part.parent is not None and part != cond:
        parent = part.parent
        if parent.type == "binary_expression" and \
                csyntax.text(parent.child_by_field_name("operator")) in ("&&", "||"):
            break
        part = parent
    node = part
    while node != cond:
        node = node.parent
        if node.type == "binary_expression":
            joins.add(csyntax.text(node.child_by_field_name("operator")))
        elif node.type != "parenthesized_expression":
            return None
    text = _replaced(part, value, "csh_r")
    check = csyntax.parse(f"int x = ({text});")
    if has_side_effects(check) or any(not _constant_name(n) for n in _names(text) - {"csh_r"}):
        return None
    while text.startswith("(") and part.type == "parenthesized_expression":
        part, text = part.named_children[0], text[1:-1].strip()
    if statement.type == "if_statement":
        if _leaves(statement.child_by_field_name("consequence")):
            return text if joins <= {"||"} else None
        alternative = statement.child_by_field_name("alternative")
        if alternative is None or not _leaves(alternative):
            return None
    return f"!({text})" if joins <= {"&&"} else None


def _replaced(node, part, new):
    """The node's text with one part of it replaced, on one line."""
    source = node.text
    start, end = part.start_byte - node.start_byte, part.end_byte - node.start_byte
    return _flat_text((source[:start] + new.encode() + source[end:]).decode("utf-8", "replace"))


# ---------------------------------------------------------------- names at the call

def _missing(call, expression):
    """Why an expression from the fixed function can't be compared with at this call, or None:
    its names must exist here and certainly have a value before the call."""
    if not expression or has_side_effects(csyntax.parse(f"int x = ({expression});")):
        return "the fix compares with an expression that has side effects or calls a function"
    function = _function(call)
    for name in sorted(_names(expression)):
        if _declaration(function, name) is not None:
            if not _assigned_before(call, function, name):
                return f"`{name}` may have no value yet before this call"
        elif not _visible(call, name):
            return f"`{name}` does not exist here"
    return None


def _names(expression):
    root = csyntax.parse(f"int csh_x = ({expression});")
    return {csyntax.text(n) for n in csyntax.walk(root) if n.type == "identifier"} - {"csh_x"}


def _constant_name(name):
    return name.isupper()


def _function(node):
    while node.parent is not None and node.type != "function_definition":
        node = node.parent
    return node


def _visible(call, expression):
    """Whether every name in expression can be used at the call: the enclosing function uses
    it, a file-scope declaration before the function declares it, or it is a constant macro
    (UPPER_CASE). Parameter names of prototypes and other functions' locals do not count."""
    function = _function(call)
    # identifiers the function itself uses: not words in comments, strings or `s->field` names
    used = {csyntax.text(n) for n in csyntax.walk(function) if n.type == "identifier"}
    declared = set()
    for node in function.parent.children if function.parent is not None else []:
        if node.end_byte <= function.start_byte and node.type != "function_definition":
            declared |= _declared_names(node)
    return all(_constant_name(name) or name in declared or name in used
               for name in set(re.findall(r"\b[A-Za-z_]\w*\b", expression)))


def _declared_names(node):
    """Names a file-scope node declares: variables, functions, macros (not parameters)."""
    if node.type in ("preproc_def", "preproc_function_def"):
        name = node.child_by_field_name("name")
        return {csyntax.text(name)} if name is not None else set()
    if node.type.startswith("preproc_"):  # #if blocks: what they declare inside
        return {n for child in node.children for n in _declared_names(child)}
    return {name for d in node.children_by_field_name("declarator") if (name := _declared_name(d))}


def _declared_name(declarator):
    while declarator is not None and declarator.type != "identifier":
        inner = declarator.child_by_field_name("declarator")
        if inner is None and declarator.type == "parenthesized_declarator":
            inner = declarator.named_children[0]
        declarator = inner
    return csyntax.text(declarator) if declarator is not None else None


def _declaration(function, name):
    """Some declaration of the name in the function: a parameter or a local variable."""
    for node in csyntax.walk(function):
        if node.type in ("parameter_declaration", "declaration") and any(
                _declared_name(d) == name for d in node.children_by_field_name("declarator")):
            return node
    return None


def _assigned_before(call, function, name):
    """Does the local variable or parameter certainly have a value when the call runs? Looks back
    from the call for an assignment that every path passes. `read(&n)` does not count: a failed
    call may leave n as it was."""
    node = call
    while node != function:
        parent = node.parent
        before = [c for c in parent.children if c.end_byte <= node.start_byte]
        if parent.type in ("if_statement", "conditional_expression"):
            before = [c for c in before if c != parent.child_by_field_name("consequence")]
        elif parent.type == "for_statement":
            before = [c for c in before if c != parent.child_by_field_name("update")]
        elif parent.type == "argument_list" or parent.type.startswith("preproc_"):
            before = []  # evaluated in any order; the other side of an #if
        for sibling in reversed(before if node.type != "case_statement" else []):
            declared = sibling.type == "declaration" and any(
                _declared_name(d) == name for d in sibling.children_by_field_name("declarator"))
            if _assigns(sibling, name):
                return not _jumped_over(function, sibling, call)
            if declared:
                return any(n.type in ("array_declarator", "static") or csyntax.text(n) == "static"
                           for n in csyntax.walk(sibling))
        node = parent
    parameters = [n for n in csyntax.walk(function) if n.type == "parameter_declaration"]
    return any(_declared_name(d) == name for p in parameters for d in p.children_by_field_name("declarator"))


def _assigns(node, name):
    """Does running this node always give the variable a value (or leave the block)?"""
    kind = node.type
    if kind == "init_declarator":
        return _declared_name(node) == name or _assigns(node.child_by_field_name("value"), name)
    if kind == "assignment_expression":
        left = node.child_by_field_name("left")
        if csyntax.text(node.child_by_field_name("operator")) == "=" and csyntax.text(left) == name:
            return True
        return _assigns(node.child_by_field_name("right"), name)
    if kind in ("if_statement", "conditional_expression"):
        if _assigns(node.child_by_field_name("condition"), name):
            return True
        sides = [node.child_by_field_name(s) for s in ("consequence", "alternative")]
        return all(s is not None and (_leaves(s) or _assigns(s, name)) for s in sides)
    if kind == "for_statement":
        first = node.child_by_field_name("initializer") or node.child_by_field_name("condition")
        return first is not None and _assigns(first, name)
    if kind in ("while_statement", "do_statement", "switch_statement"):
        return _assigns(node.child_by_field_name("condition"), name)
    if kind == "binary_expression" and csyntax.text(node.child_by_field_name("operator")) in ("&&", "||"):
        return _assigns(node.child_by_field_name("left"), name)
    if kind == "compound_statement" and _declaration(node, name) is not None:
        return False  # a variable of the same name inside the block
    if kind == "sizeof_expression" or kind.startswith("preproc_"):
        return False
    return any(_assigns(c, name) for c in node.named_children)


def _leaves(node):
    """Does this branch always leave: return, goto, break, continue or a call that never returns?"""
    if node.type in LEAVING:
        return True
    if node.type == "if_statement":
        sides = [node.child_by_field_name(s) for s in ("consequence", "alternative")]
        return all(s is not None and _leaves(s) for s in sides)
    if node.type == "expression_statement":
        return any(c.type == "call_expression" and csyntax.callee(c) in csyntax.EXIT_CALLS
                   for c in node.named_children)
    if node.type in ("compound_statement", "else_clause"):
        return any(_leaves(c) for c in node.named_children)
    return False


def _jumped_over(function, assignment, call):
    """Can a goto or a case label lead to the call without passing the assignment?"""
    return any(n.type in ("labeled_statement", "case_statement")
               and assignment.end_byte <= n.start_byte <= call.start_byte
               for n in csyntax.walk(function))


# ---------------------------------------------------------------- the failure a call reports

def failure_value(check, returned=()):
    """A value that means failure for this call, as (C expression, where it comes from), or
    (None, why not). `returned`: the constants the callee's own code returns, preferred when one
    of them is a failure."""
    if check["value"]["kind"] != "return":
        return None, "the failure is an output value, not a return value"
    op, compared, reason = failure_test(check)
    if reason:
        return None, reason
    other = compared.get("text") if compared else "0"
    op = {"!": "==", "truth": "!="}.get(op, op)
    if compared and compared.get("kind") == "argument":
        # compared with the requested size: the plainest failure is that nothing was done
        return ("0", "the fix's check") if op in ("!=", "<", "<=") else \
            (None, "a result that is too large is not a reported failure")
    if any(not _constant_name(n) for n in _names(other)):
        return None, "the fix compares with a variable"
    if op == "==":
        return other, "the fix's check"
    if op in (">", ">="):
        return None, "a result that is too large is not a reported failure"
    limit = _number(other)
    for value in returned:
        number = _number(value)
        if number is not None and limit is not None:
            if {"<": number < limit, "<=": number <= limit, "!=": number != limit}[op]:
                return value, "a value the callee returns"
        elif op == "!=" and csyntax.norm(value) != csyntax.norm(other):
            return value, "a value the callee returns"
    if limit is None or op == "!=":
        return None, "the fix does not say which value reports a failure"
    if op == "<=":
        return str(min(limit, 0)), "the fix's check"
    return str(-1 if limit == 0 else min(limit - 1, 0)), "the fix's check"


def _number(code):
    code = csyntax.norm(code or "").strip("()")
    if code in csyntax.NULL_NAMES:
        return 0
    try:
        return int(re.sub(r"(?<=[0-9a-fA-F])[uUlL]+$", "", code), 0)
    except ValueError:
        return None


def returned_constants(root, name):
    """Constants a function's own code returns, in order: `return -1;`, `return ERR_READ;`."""
    found = []
    for function in csyntax.walk(root):
        if function.type != "function_definition" or \
                _declared_name(function.child_by_field_name("declarator")) != name:
            continue
        for node in csyntax.walk(function):
            if node.type == "return_statement" and node.named_children:
                value = _strip_casts(node.named_children[0])
                if csyntax.is_constant_expr(value) and value.type != "string_literal":
                    found.append(_flat(value))
    return list(dict.fromkeys(found))


# ---------------------------------------------------------------- helpers

def _flat(node):
    """A node's text on one line without comments, to repeat it without moving later lines."""
    comments = [n for n in csyntax.walk(node) if n.type == "comment"]
    text, position = [], node.start_byte
    for c in comments:
        text.append(node.text[position - node.start_byte:c.start_byte - node.start_byte])
        position = c.end_byte
    text.append(node.text[position - node.start_byte:])
    return _flat_text(b" ".join(text).decode("utf-8", "replace"))


def _flat_text(code):
    return re.sub(r"\s*\\?\n\s*", " ", code)


def _keep_lines(node, code):
    """Code that replaces a node, with as many line breaks as the node had."""
    return code + "\n" * (node.text.count(b"\n") - code.count("\n"))


def _parameter_types(signature):
    """`void*(int,size_t)` -> ["int", "size_t"]; no types when one is a function pointer."""
    m = re.fullmatch(r"[^(]*\(([^()]*)\)", signature or "")
    return [t.strip() for t in m[1].split(",")] if m else []


def _scanf_conversions(call):
    args = csyntax.argument_nodes(call)
    fmt_index = 0 if csyntax.callee(call) in ("scanf", "vscanf") else 1
    if fmt_index >= len(args) or args[fmt_index].type != "string_literal":
        return None
    fmt = csyntax.text(args[fmt_index]).replace("%%", "")
    return sum(1 for star, conversion in CONVERSION_RE.findall(fmt) if not star and conversion != "n")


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
