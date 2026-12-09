"""Evaluate simple C constant expressions: `4096`, `0x10`, `(1 << 16)`, `64 * 1024U`."""

import ast
import operator
import re
import warnings

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.FloorDiv: operator.floordiv, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
        ast.BitOr: operator.or_, ast.BitAnd: operator.and_}
_SUFFIX_RE = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b")

# Sizes on a common 64-bit platform (LP64).
TYPE_SIZES = {"char": 1, "signed char": 1, "unsigned char": 1, "uint8_t": 1, "int8_t": 1,
              "short": 2, "unsigned short": 2, "uint16_t": 2, "int16_t": 2,
              "int": 4, "unsigned int": 4, "unsigned": 4, "uint32_t": 4, "int32_t": 4, "float": 4,
              "long": 8, "unsigned long": 8, "long long": 8, "unsigned long long": 8,
              "uint64_t": 8, "int64_t": 8, "size_t": 8, "ssize_t": 8, "double": 8}


def evaluate(text, names=None):
    """The integer value of a constant expression, or None if it isn't one.
    names maps macro names to values."""
    text = _SUFFIX_RE.sub(r"\1", text.strip())
    if not text or len(text) > 200:
        return None
    try:
        with warnings.catch_warnings():  # macro bodies may hold strings with odd escapes
            warnings.simplefilter("ignore")
            tree = ast.parse(text.replace("/", "//"), mode="eval")
    except SyntaxError:
        return None

    def ev(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and names and node.id in names:
            return names[node.id]
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            left, right = ev(node.left), ev(node.right)
            if left is None or right is None or (isinstance(node.op, ast.FloorDiv) and right == 0):
                return None
            return _OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = ev(node.operand)
            return None if value is None else (-value if isinstance(node.op, ast.USub) else value)
        return None

    return ev(tree.body)


def type_size(type_name):
    """Size of a C type such as `unsigned char[18]` or `int`, or None if unknown."""
    t = re.sub(r"\s+", " ", type_name.replace("const ", "")).strip()
    match = re.fullmatch(r"(.+?)\s*\[(\d+)\]", t)
    if match:
        inner = type_size(match[1])
        return inner * int(match[2]) if inner is not None else None
    if t.endswith("*"):
        return 8
    return TYPE_SIZES.get(t)
