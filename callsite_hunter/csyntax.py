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


def conditions(root):
    """(condition node, statement) for every if/while/do/for condition."""
    for node in walk(root):
        if node.type in CONDITIONAL_STATEMENTS:
            cond = node.child_by_field_name("condition")
            if cond is not None:
                yield cond, node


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


def comparison(value_node, condition):
    """How the condition tests a value: (operator, other side node or None).

    `f() != n` -> ("!=", n); `!f()` -> ("!", None); `if (f())` -> ("truth", None).
    """
    node = value_node
    while node is not None and node != condition:
        parent = node.parent
        if parent is None:
            break
        if parent.type == "binary_expression":
            op = text(parent.child_by_field_name("operator"))
            if op in ("==", "!=", "<", "<=", ">", ">="):
                left, right = parent.child_by_field_name("left"), parent.child_by_field_name("right")
                return op, (right if left == node else left)
            if op in ("&&", "||"):
                return "truth", None
        if parent.type == "unary_expression" and text(parent.child_by_field_name("operator")) == "!":
            return "!", None
        node = parent
    return "truth", None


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


def only_null_checked(condition, term):
    """Is the term only compared with NULL in the condition (`p == NULL`, `NULL != p`)? Such a
    check is about the call that produced p (type I), not about the calls p is passed to."""
    found = False
    for n in walk(condition):
        if norm(text(n)) != term or n.type not in TERM_TYPES:
            continue
        parent = n.parent
        while parent is not None and parent.type == "parenthesized_expression":
            parent = parent.parent
        if parent is None or parent.type != "binary_expression" or \
                text(parent.child_by_field_name("operator")) not in ("==", "!="):
            return False
        other = parent.child_by_field_name("right" if parent.child_by_field_name("left") == n or
                                           n in walk(parent.child_by_field_name("left")) else "left")
        while other is not None and other.type in ("cast_expression", "parenthesized_expression"):
            other = other.child_by_field_name("value") or (other.named_children[-1]
                                                          if other.named_children else None)
        # `(QuantumInfo *) NULL` is NULL; `n == 0` is a value check, not a null check
        if other is None or norm(text(other)) not in NULL_NAMES:
            return False
        found = True
    return found


def mentions(code, term):
    """Does the (normalized) code use the term as a whole expression or variable?"""
    return re.search(r"(?<![\w.>])" + re.escape(term) + r"(?![\w(\[])", code) is not None \
        or (term.endswith(")") and term in code)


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
