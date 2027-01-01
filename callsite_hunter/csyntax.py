"""C syntax helpers on top of tree-sitter: calls, conditions and the terms they use."""

import re

import tree_sitter_c
from tree_sitter import Language, Parser

_parser = Parser(Language(tree_sitter_c.language()))

LOOPS_AND_SWITCH = {"for_statement", "while_statement", "do_statement", "switch_statement"}
CONDITIONAL_STATEMENTS = {"if_statement", "while_statement", "do_statement", "for_statement"}
LITERALS = {"number_literal", "null", "true", "false", "char_literal", "string_literal",
            "concatenated_string"}
TERM_TYPES = {"identifier", "field_expression", "subscript_expression", "call_expression",
              "pointer_expression"}
# Expressions a checked value can pass through and still be the value being checked.
PASS_THROUGH = {"parenthesized_expression", "binary_expression", "unary_expression",
                "assignment_expression", "cast_expression", "comma_expression"}
NULL_NAMES = {"NULL", "nullptr"}


def parse(code):
    return _parser.parse(code.encode("utf-8", "replace")).root_node


def text(node):
    return node.text.decode("utf-8", "replace")


def norm(code):
    """Code without whitespace, so formatting differences don't matter."""
    return re.sub(r"\s+", "", code)


def line(node):
    return node.start_point[0] + 1


def walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def is_statement(node):
    return node.type.endswith("_statement") or node.type == "declaration"


def enclosing_statement(node):
    while node is not None and not is_statement(node):
        node = node.parent
    return node


def calls(root):
    return [n for n in walk(root) if n.type == "call_expression" and not is_cast_call(n)]


def is_cast_call(node):
    """`(JDIMENSION)(x)` parses as a call of `(JDIMENSION)`, but a bare name in parentheses
    is a cast to a typedef: calls through pointers look like `(*f)(x)`."""
    function = node.child_by_field_name("function")
    return (function is not None and function.type == "parenthesized_expression"
            and function.named_child_count == 1 and function.named_children[0].type == "identifier")


# Calls that never return. Projects add their own (see exit_names): error macros that return
# or jump (ImageMagick's ThrowReaderException), or call a fatal handler (libjpeg's ERREXIT).
DEFAULT_EXITS = frozenset({"exit", "abort", "_exit", "_Exit", "quick_exit", "longjmp", "siglongjmp",
                           "__builtin_unreachable", "__builtin_trap", "err", "errx"})
EXIT_CALLS = set(DEFAULT_EXITS)

_MACRO_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)\([^)]*\)((?:[^\n]*\\\n)*[^\n]*)", re.M)
_LEAVES_RE = re.compile(r"\b(return|goto|longjmp|siglongjmp)\b"
                        r"|\b\w*(exit|abort|fatal|panic)\w*\s*\)?\s*\(", re.I)
_NORETURN_RE = re.compile(r"(?:_Noreturn|noreturn|NORETURN|__dead2|__dead|NO_RETURN|__LA_DEAD)"
                          r"[^;{}\n]*?\b(\w+)\s*\([^;{}\n]*\)\s*;|\b(\w+)\s*\([^;{}\n]*\)[^;{}\n]*?"
                          r"(?:__attribute__\s*\(\(\s*(?:__)?noreturn|_Noreturn|NORETURN|__dead2|__LA_DEAD)")
SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}


def exit_names(src):
    """Names in a project that never return: function-like macros whose body returns, jumps or
    calls something called *exit/abort/fatal/panic, and functions declared noreturn."""
    names = set()
    for path in sorted(src.rglob("*")):
        if path.suffix.lower() not in SOURCE_SUFFIXES or not path.is_file():
            continue
        code = path.read_text(errors="replace")
        for name, body in _MACRO_RE.findall(code):
            if _LEAVES_RE.search(body) and always_leaves(body.replace("\\\n", "\n")):
                names.add(name)
        for a, b in _NORETURN_RE.findall(code):
            names.add(a or b)
    return sorted(names - {"if", "while", "for", "switch", "return", "sizeof"})


CONDITIONAL = {"if_statement", "conditional_expression", "while_statement", "for_statement",
               "switch_statement", "case_statement", "binary_expression"}


def always_leaves(body):
    """Does a macro body leave on every path? `return x;` and `(handler)(...)` do;
    `if (r < 0) return 0;` doesn't. A `do { ... } while (0)` wrapper is looked through, and
    `a && exit()` (binary_expression) counts as conditional."""
    root = parse("void f(void)\n{\n" + body + ";\n}\n")
    for node in walk(root):
        leaves = node.type in ("return_statement", "goto_statement") or (
            node.type == "call_expression" and _LEAVES_RE.search(callee(node) + "(")
            and not is_cast_call(node))
        if not leaves:
            continue
        parent, conditional = node.parent, False
        while parent is not None and parent.type != "function_definition":
            if parent.type in CONDITIONAL and not (parent.type == "binary_expression" and
                                                   text(parent.child_by_field_name("operator")) == ","):
                conditional = True
                break
            parent = parent.parent
        if not conditional:
            return True
    return False


def set_exits(names):
    EXIT_CALLS.clear()
    EXIT_CALLS.update(DEFAULT_EXITS, names)


def callee(call):
    return norm(text(call.child_by_field_name("function")))


def callee_name(call):
    """The name a call site is matched by: the function, or for a call through a pointer the
    member it is stored in: `(*cinfo->mem->alloc_sarray)(...)` -> alloc_sarray."""
    node = call.child_by_field_name("function")
    while node is not None:
        if node.type in ("parenthesized_expression", "pointer_expression"):
            inner = node.named_children[0] if node.named_children else None
            node = node.child_by_field_name("argument") or inner
        elif _misparsed_cast(node):  # `(T)(*p->f)(...)` with T unknown reads as a call of (T)
            node = node.child_by_field_name("arguments").named_children[0]
        else:
            break
    if node is not None and node.type == "field_expression":
        return text(node.child_by_field_name("field"))
    return callee(call)


def _misparsed_cast(node):
    """`(T)(x)`: a cast to a type the parser does not know looks like calling (T) with x."""
    if node.type != "call_expression":
        return False
    function, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
    return (function is not None and function.type == "parenthesized_expression"
            and len(function.named_children) == 1 and function.named_children[0].type == "identifier"
            and args is not None and len(args.named_children) == 1)


def arguments(call):
    args = call.child_by_field_name("arguments")
    return [norm(text(a)) for a in args.named_children if a.type != "comment"] if args else []


def call_key(call):
    return callee(call), tuple(arguments(call))


def is_top_call(call):
    """Is the call's value used by its statement directly, not passed into another call?"""
    node = call.parent
    while node is not None and not is_statement(node):
        if node.type == "argument_list":
            return False
        node = node.parent
    return True


def checked_directly(call, condition):
    """Is the call's return value tested by the condition, e.g. `if (f(x) != n)`?"""
    node = call
    while node is not None and node != condition:
        parent = node.parent
        if parent is None or parent.type not in PASS_THROUGH | {condition.type}:
            return False
        if parent.type == "assignment_expression" and parent.child_by_field_name("right") != node:
            return False
        node = parent
    return node == condition


def conditions(root):
    """(condition node, statement) for every if/while/do/for condition."""
    for node in walk(root):
        if node.type in CONDITIONAL_STATEMENTS:
            cond = node.child_by_field_name("condition")
            if cond is not None:
                yield cond, node


NEGATED = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">", "truth": "!", "!": "truth"}
FLIPPED = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}


def strip(node):
    """The expression without the parentheses and casts around it."""
    while True:
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            node = node.named_children[0]
        elif node.type == "cast_expression":
            node = node.child_by_field_name("value")
        elif _misparsed_cast(node):
            node = node.child_by_field_name("arguments").named_children[0]
        else:
            return node


def bare(node):
    """The code of an expression without whitespace, casts and redundant parentheses, so
    `(size_t) n > (max)` and `n > max` are the same."""
    inner = strip(node)
    if inner.child_count == 0:
        code = text(inner)
    else:
        code = "".join(bare(c) for c in inner.children if c.type != "comment")
    simple = inner.type not in ("binary_expression", "conditional_expression", "assignment_expression")
    return code if simple or node.type != "parenthesized_expression" else f"({code})"


class Atom:
    """One test inside a condition. When the condition is true, `left operator right` holds, or
    with right None: left is nonzero ("truth") or zero ("!").

    path lists the && and || around the test, seen after moving every `!` inwards."""

    def __init__(self, node, left, operator, right, path):
        self.node, self.left, self.operator, self.right, self.path = node, left, operator, right, path

    def alone_implies(self, connector):
        """Is the test joined to the rest of its condition by this connector only?"""
        return all(c == connector for c in self.path)

    def is_zero_test(self):
        return self.right is None or (self.operator in ("==", "!=")
                                      and bare(self.right) in ("0", "NULL", "nullptr", "0U", "0L", "0UL"))

    def is_null_test(self):
        return self.right is not None and bare(self.right) in NULL_NAMES

    def key(self):
        """The same for a test and its opposite, for `a < b` and `b > a`, for `!p` and
        `p == NULL`: rewriting a check in another style is not a new check."""
        if self.is_zero_test():
            return "zero", bare(self.left)
        left, right = bare(self.left), bare(self.right)
        if self.operator in ("==", "!="):
            return "==", *sorted((left, right))
        return ("<", left, right) if self.operator in ("<", ">=") else ("<", right, left)


def atoms(condition):
    """The single tests of a condition, in order: `a < 0 || !(b && c)` -> a < 0, !b, !c."""
    found = []

    def visit(node, negated, path):
        node = strip(node)
        op = node.child_by_field_name("operator") if node.type in ("binary_expression",
                                                                   "unary_expression") else None
        op = text(op) if op is not None else None
        if op == "!":
            return visit(node.child_by_field_name("argument"), not negated, path)
        if op in ("&&", "||"):
            joined = {"&&": "||", "||": "&&"}[op] if negated else op
            visit(node.child_by_field_name("left"), negated, (*path, joined))
            return visit(node.child_by_field_name("right"), negated, (*path, joined))
        left, right, operator = node, None, "truth"
        if op in FLIPPED:
            left, right, operator = node.child_by_field_name("left"), node.child_by_field_name("right"), op
            if is_literal(strip(left)) and not is_literal(strip(right)):  # `NULL == p`
                left, right, operator = right, left, FLIPPED[op]
        found.append(Atom(node, left, NEGATED[operator] if negated else operator, right, path))
        return None

    if condition.named_child_count or condition.child_count == 0:
        visit(condition, False, ())
    return found


def declared_pointers(root):
    """{name: number of stars} of the function's parameters and local variables that are pointers."""
    names = {}
    for node in walk(root):
        depth = 0
        while node is not None and node.type == "pointer_declarator":
            node, depth = node.child_by_field_name("declarator"), depth + 1
        if depth and node is not None and node.type == "identifier":
            names[text(node)] = max(depth, names.get(text(node), 0))
    return names


def declared_names(root):
    """Names the function declares itself: its parameters and local variables."""
    names = set()
    for node in walk(root):
        if node.type in ("parameter_declaration", "declaration", "init_declarator", "array_declarator",
                         "pointer_declarator"):
            for child in node.children_by_field_name("declarator"):
                while child is not None and child.type != "identifier":
                    child = child.child_by_field_name("declarator")
                if child is not None:
                    names.add(text(child))
    return names


def terms(condition):
    """The values a condition checks: variables, fields, array elements and calls.

    Constants are left out. A call that is the condition's test itself, like `overflow2(a, b)`,
    contributes its arguments too.
    """
    found = set()

    def visit(node, predicate_position):
        if node.type in LITERALS or (node.type == "identifier" and text(node) in NULL_NAMES):
            return
        if node.type == "sizeof_expression":
            return
        if node.type in TERM_TYPES:
            found.add(norm(text(node)))
            if node.type == "call_expression" and predicate_position:
                for arg in node.child_by_field_name("arguments").named_children:
                    visit(arg, False)
            return
        # A predicate call keeps that role through parentheses and && / ||, but not through `!`
        # or a comparison: `!gdImageTrueColor(im)` tests a property of im, not im itself.
        child_predicate = predicate_position and (
            node.type == "parenthesized_expression"
            or (node.type == "binary_expression"
                and text(node.child_by_field_name("operator")) in ("&&", "||")))
        for child in node.named_children:
            visit(child, child_predicate)

    visit(condition, True)
    return found


# Calls that only report a value (log, trace, print, assert): passing an unchecked value to
# them is harmless, so a fix's check is never about them. snprintf/sprintf write to a buffer
# and are not in this list.
REPORTING_RE = re.compile(r"^(printf|fprintf|vfprintf|puts|fputs|assert|perror|syslog)$"
                          r"|log|trace|debug|dbg|warn|_msg$|message|report|progress", re.I)


def is_reporting(name):
    return bool(REPORTING_RE.search(name or ""))


# Pure arithmetic helpers (min, max, ceildiv, abs, clamp...) cannot fail: when a fix checks
# their result, it checks the arithmetic of that one site, not a contract of the call.
ARITHMETIC_RE = re.compile(r"(^|_)(min|max|abs|clamp|ceil|floor|round|div|mul|add|sub|"
                           r"ceildiv|floordiv|floordivpow2|ceildivpow2|adds|muls)($|_|s$)"
                           r"|^Magick(Min|Max|Absolute)|^(f?min|f?max|abs|labs|llabs|fabs)f?$", re.I)


def is_arithmetic(name):
    return bool(ARITHMETIC_RE.search(name or ""))


# Calls that take a size, length or count, where a bad value reads or writes out of bounds.
SIZED_RE = re.compile(r"alloc|mem(cpy|move|set|ory)|cpy|cat$|copy|read|write|extent|append|resize"
                      r"|consume|skip|size|length|buf", re.I)


def takes_size(name):
    return bool(SIZED_RE.search(name or ""))


def is_allocation(name):
    return bool(re.search(r"alloc|acquire\w*memory", name or "", re.I))


# Helpers that test their arguments and return a flag: `overflow2(a, b)`, `IsValidSize(n)`.
VALIDATOR_RE = re.compile(r"overflow|sanity|valid|illegal|exceed|too_?(big|large|long|many)"
                          r"|out_?of_?(range|bound)", re.I)


def is_validator(name):
    return bool(VALIDATOR_RE.search(name or ""))


# Calls that only tell a size, position or limit: checks compare values with them.
MEASURE_RE = re.compile(r"(size|length|len|range|limit)$|^tell|tell$", re.I)


def is_measure(name):
    return bool(MEASURE_RE.search(name or ""))


# Calls that give something back: their result is not a value that can be wrong.
RELEASE_RE = re.compile(r"destroy|free|relinquish|release|delete|close", re.I)


def is_release(name):
    return bool(RELEASE_RE.search(name or ""))


def is_comparison(name):
    """strcmp and its like answer a question about their arguments: neither answer is a failure."""
    return bool(re.search(r"cmp$|compare$", name or "", re.I))


def assigned_in(node):
    """The variables a piece of code sets."""
    return {a.target for a in assignments(node)}


def has_exit(node):
    """Does the code leave the current block: return, goto, or break/continue of an outer loop?"""
    def visit(n, in_loop):
        if n.type in ("return_statement", "goto_statement"):
            return True
        if n.type in ("break_statement", "continue_statement") and not in_loop:
            return True
        if n.type == "call_expression" and callee(n) in EXIT_CALLS:
            return True
        return any(visit(c, in_loop or n.type in LOOPS_AND_SWITCH) for c in n.named_children)
    return visit(node, False)


def leaves_function(node):
    """Does the code leave the function on this path: return, goto or a call that never returns?"""
    return any(n.type in ("return_statement", "goto_statement")
               or n.type == "call_expression" and callee(n) in EXIT_CALLS for n in walk(node))


def summarize_branch(node):
    """What a failure branch does: how it leaves and which functions it calls."""
    if node is None:
        return {"exit": None, "calls": []}
    exit_text = None
    for n in walk(node):
        if n.type in ("return_statement", "goto_statement", "break_statement", "continue_statement"):
            exit_text = re.sub(r"\s+", " ", text(n)).rstrip(";")
            break
    return {"exit": exit_text, "calls": [callee(c) for c in calls(node) if is_top_call(c)]}


def is_literal(node):
    return node.type in LITERALS or (node.type == "identifier" and text(node) in NULL_NAMES)


def pointer_parameters(root):
    """Names of the pointer parameters of the function(s) in root."""
    names = set()
    for node in walk(root):
        if node.type != "parameter_declaration":
            continue
        declarator = node.child_by_field_name("declarator")
        if declarator is not None and declarator.type == "pointer_declarator":
            while declarator.type == "pointer_declarator":
                declarator = declarator.child_by_field_name("declarator")
            if declarator is not None and declarator.type == "identifier":
                names.add(text(declarator))
    return names


ARITHMETIC = {"*", "+", "-", "<<"}


def argument_nodes(call):
    args = call.child_by_field_name("arguments")
    return [a for a in args.named_children if a.type != "comment"] if args else []


def is_constant_expr(node):
    """Literals, sizeof and ALL_CAPS macros only."""
    for n in walk(node):
        if n.type == "identifier" and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", text(n)):
            return False
        if n.type == "call_expression" and not callee(n).isupper():
            return False
        if n.type == "sizeof_expression":
            continue
    return True


def arg_shape(node):
    """The arithmetic in an argument that can overflow: `*`, `+`, `-`, `<<` on a variable."""
    shapes = set()
    for n in walk(node):
        if n.type == "binary_expression":
            op = text(n.child_by_field_name("operator"))
            if op in ARITHMETIC and not (is_constant_expr(n.child_by_field_name("left"))
                                         and is_constant_expr(n.child_by_field_name("right"))):
                shapes.add(op)
    return sorted(shapes)


def variable_factors(node):
    """Non-constant factors in the largest product of an expression (`w * 4 * h` -> 2)."""
    best = 0
    for n in walk(node):
        if n.type != "binary_expression" or text(n.child_by_field_name("operator")) != "*":
            continue
        operands, stack = [], [n]
        while stack:
            x = stack.pop()
            while x.type in ("parenthesized_expression", "cast_expression"):
                x = x.named_children[-1]
            if x.type == "binary_expression" and text(x.child_by_field_name("operator")) == "*":
                stack += [x.child_by_field_name("left"), x.child_by_field_name("right")]
            else:
                operands.append(x)
        best = max(best, sum(1 for o in operands if not is_constant_expr(o)))
    return best


PREPROCESSOR_BRANCHES = {"preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef"}


def is_preprocessor_branch(node):
    return node.type in PREPROCESSOR_BRANCHES


def directive(node):
    """The first line of a preprocessor branch, e.g. `#ifdef NETWARE`."""
    return norm(text(node).split("\n", 1)[0])


def ancestors(node):
    node = node.parent
    while node is not None:
        yield node
        node = node.parent


class Assignment:
    """A place that gives a variable or field a value. value is None for `n++`, call is the
    call the value comes from, if it is one, and update marks `n += 2` and `n++`."""

    def __init__(self, node, target, value, update):
        self.node, self.target, self.value, self.update = node, target, value, update
        source = strip(value) if value is not None and not update else None
        self.call = source if source is not None and source.type == "call_expression" else None


def assignments(root):
    """Every assignment, initialised declaration and ++/-- in the code, in order."""
    found = []
    for node in walk(root):
        if node.type == "assignment_expression":
            operator = text(node.child_by_field_name("operator"))
            found.append(Assignment(node, bare(node.child_by_field_name("left")),
                                    node.child_by_field_name("right"), operator != "="))
        elif node.type == "init_declarator":
            name = node.child_by_field_name("declarator")
            while name.child_by_field_name("declarator") is not None:
                name = name.child_by_field_name("declarator")
            found.append(Assignment(node, bare(name), node.child_by_field_name("value"), False))
        elif node.type == "update_expression":
            found.append(Assignment(node, bare(node.child_by_field_name("argument")), None, True))
    return found


BLOCKS = {"compound_statement", "case_statement"}


def reaches(earlier, later):
    """Can the code at `later` run right after `earlier`, which comes before it in the text? Not if
    they are in different branches of an if or switch, or the block of earlier leaves first."""
    above_later = {(a.start_byte, a.end_byte, a.type) for a in ancestors(later)}
    child = earlier
    for parent in ancestors(earlier):
        if (parent.start_byte, parent.end_byte, parent.type) in above_later:
            if parent.type == "if_statement":
                alternative = parent.child_by_field_name("alternative")
                return not (child == parent.child_by_field_name("consequence") and alternative is not None
                            and alternative.start_byte <= later.start_byte < alternative.end_byte)
            return child.type != "case_statement"
        if parent.type in BLOCKS and _block_leaves(child, later):
            return False
        child = parent
    return True


def _block_leaves(statement, later):
    """Does a statement after this one in its block jump somewhere that skips `later`?"""
    after = statement.next_named_sibling
    while after is not None:
        node = after
        if node.type == "expression_statement" and node.named_child_count:
            call = node.named_children[0]
            if call.type == "call_expression" and callee(call) in EXIT_CALLS:
                return True
        if node.type in ("return_statement", "goto_statement"):
            return True
        if node.type in ("break_statement", "continue_statement"):
            kinds = LOOPS_AND_SWITCH if node.type == "break_statement" else \
                LOOPS_AND_SWITCH - {"switch_statement"}
            left = next((a for a in ancestors(node) if a.type in kinds), None)
            return left is None or left.start_byte <= later.start_byte < left.end_byte
        after = after.next_named_sibling
    return False


def operands(node, inside=()):
    """(value, arithmetic around it) for the values an expression is computed from. Looks through
    casts, arithmetic and min/max helpers, not into other calls: in `n * 4 + size(p)`, n and
    size(p) are operands and p is not. An offset in `&buf[n]` counts as an addition."""
    node = strip(node)
    if node.type == "binary_expression":
        op = text(node.child_by_field_name("operator"))
        for field in ("left", "right"):
            yield from operands(node.child_by_field_name(field), (*inside, op))
    elif node.type == "conditional_expression":
        for field in ("consequence", "alternative"):
            if node.child_by_field_name(field) is not None:
                yield from operands(node.child_by_field_name(field), inside)
    elif node.type == "call_expression" and is_arithmetic(callee_name(node)):
        for argument in argument_nodes(node):
            yield from operands(argument, inside)
    elif node.type == "pointer_expression" and text(node.child_by_field_name("operator")) == "&" \
            and strip(node.child_by_field_name("argument")).type == "subscript_expression":
        element = strip(node.child_by_field_name("argument"))
        yield from operands(element.child_by_field_name("argument"), (*inside, "+"))
        yield from operands(element.child_by_field_name("index"), (*inside, "+"))
    else:
        yield node, inside
