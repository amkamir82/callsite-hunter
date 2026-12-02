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
    return [n for n in walk(root) if n.type == "call_expression"]


def callee(call):
    return norm(text(call.child_by_field_name("function")))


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
        if n.type == "call_expression" and callee(n) in ("exit", "abort", "_exit"):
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
