"""Stage 2, select: keep the fixes that repair a call site, and learn the incorrect usage.

For each changed function, the code before and after the fix is compared:

  Type I   the fix starts checking a call's return value or output argument:
           `gdGetBuf(buf, n, ctx);` -> `if (gdGetBuf(buf, n, ctx) != n) return -1;`
  Type II  the fix adds a check on a call's arguments before the call:
           `f(vc, ch);` -> `if (ch) f(vc, ch);`  or  `if (color < 0) return; ... f(im, color);`

The call must exist before the fix too (same function, same number of arguments): a fix that adds
a new call or changes the function's prototype is out of scope, as in the SimCall paper.
The result for each fix is a list of patterns: the callee and what its correct use needs.

A rule describes the failure, whichever way the fix wrote its check: `if (p != NULL) use(p);` and
`if (p == NULL) return;` both give the failure `== NULL` (check.operator, check.compared_to and
guard.requires; check.polarity says how the fix wrote it).
"""

import json
import logging
import re
from collections import Counter
from pathlib import Path

from . import align, sizes
from . import csyntax as cs

log = logging.getLogger(__name__)


def fix_functions(cve_dir):
    """(info, function info, pre code, post code) for every function the fix modified."""
    info = json.loads((cve_dir / "info.json").read_text())
    for function in info.get("functions", []):
        if function.get("status") != "modified":
            continue
        pre, post = (
            _whole_function((cve_dir / function[when]).read_text(errors="replace"),
                            cve_dir / (side + Path(info["file"]).suffix), function["name"])
            for when, side in (("before", "pre"), ("after", "post")))
        yield info, function, pre, post


def _whole_function(code, path, name):
    """The function's code, cut from the file again if stage 1 cut it at the wrong lines.

    Stage 1 finds functions by counting newlines but cuts them with str.splitlines(), which also
    splits at form feeds. In files with form feeds it saves some lines before the function and
    misses its end."""
    if _is_whole(code, name) or not path.exists():
        return code
    source = path.read_text(errors="replace")
    wanted, lines, pieces = code.splitlines(), source.split("\n"), source.splitlines()
    for start in range(len(pieces) - len(wanted) + 1):
        if pieces[start:start + len(wanted)] == wanted:
            whole = "\n".join(lines[start:start + len(wanted)])
            if _is_whole(whole, name):
                return whole
    return code


def _is_whole(code, name):
    header = code.partition("{")[0]
    return code.rstrip().endswith("}") and re.search(
        r"\b" + re.escape(name.rpartition("::")[2]) + r"\s*\(", header) is not None


class Check:
    """A condition the fix added or changed, with the tests in it that are new."""

    def __init__(self, condition, statement, atoms, replaces):
        self.condition, self.statement, self.atoms = condition, statement, atoms
        self.replaces = replaces  # some tests in the condition are old: the statement existed


class Code:
    """One version of a function: its calls, tests and the places that give a variable a value."""

    def __init__(self, code):
        self.root = cs.parse(code)
        self.calls = cs.calls(self.root)
        self.tests = [(atom, cond, stmt) for cond, stmt in cs.conditions(self.root)
                      for atom in cs.atoms(cond)]
        self.outputs = cs.pointer_parameters(self.root)
        self.locals = cs.declared_names(self.root)
        self.pointers = cs.declared_pointers(self.root)
        self.assignments = cs.assignments(self.root)
        self.statements = Counter(cs.norm(cs.text(n)) for n in cs.walk(self.root)
                                  if n.type in ("expression_statement", "return_statement"))

    def is_constant(self, name):
        """Is the name a macro or enumerator: has capitals, and the function doesn't declare it?"""
        return name.isidentifier() and name != name.lower() and name not in self.locals

    def is_null_test(self, atom):
        return atom.is_null_test() or atom.right is None and cs.bare(atom.left) in self.pointers

    def checked_value(self, atom):
        """The call whose result the test is about, as (call, value, variable, operator, other).

        If both sides are computed, it is about the one that got its value last. A size asked for
        in the test itself (`n > GetBlobSize(image)`) is the limit, not the checked value."""
        sides = [(atom.left, atom.operator, atom.right)]
        if atom.right is not None:
            sides.append((atom.right, cs.FLIPPED[atom.operator], atom.left))
        found = []
        for node, operator, other in sides:
            call = cs.strip(node)
            if other is not None and call.type == "call_expression" and cs.is_measure(cs.callee_name(call)):
                continue
            source = self._source(node, atom.node.start_byte)
            if source:
                found.append((source[0], (*source[1:], operator, other)))
        latest = max(found, key=lambda f: f[0])[1] if found else None
        return latest if latest and latest[0] is not None else None

    def writer(self, node, before):
        """The assignment that gave the expression its value, if the last writer is one."""
        term = cs.bare(node)
        reaching = [a for a in self.assignments
                    if a.target == term and a.node.end_byte <= before and cs.reaches(a.node, node)]
        return reaching[-1] if reaching else None

    def _source(self, node, before):
        """(position, call or None, value, variable) of what gave the expression its value."""
        node = cs.strip(node)
        if node.type == "call_expression":
            return node.start_byte, node, {"kind": "return"}, None
        if node.type == "assignment_expression":  # `(n = read(...)) < 0`
            call = cs.strip(node.child_by_field_name("right"))
            return (node.start_byte, call if call.type == "call_expression" else None, {"kind": "return"},
                    cs.bare(node.child_by_field_name("left")))
        if node.type not in cs.TERM_TYPES:
            return None
        term = cs.bare(node)
        writers = [(a.node, a.call, {"kind": "return"}) for a in self.assignments if a.target == term]
        for call in self.calls:
            index = _output_index(call, term, self.outputs)
            if index is not None:
                writers.append((call, call, {"kind": "output", "index": index}))
        reaching = [w for w in writers if w[0].end_byte <= before and cs.reaches(w[0], node)]
        if not reaching:
            return None
        writer, call, value = max(reaching, key=lambda w: w[0].start_byte)
        return writer.start_byte, call, value, term


class FunctionFix:
    """One function before and after the fix."""

    def __init__(self, pre, post):
        self.pre, self.post = Code(pre), Code(post)
        pairs = align.pair(self.pre.calls, self.post.calls, cs.call_key,
                           lambda c: (cs.callee(c), len(cs.argument_nodes(c))))
        self.before = {self.post.calls[j].start_byte: self.pre.calls[i] for j, i in pairs.items()}
        self.checks = self._new_checks()

    def _new_checks(self):
        """Checks the fix added or changed. Rewriting a test in another style or moving it is not a
        change. Tests that are new only because the fix added #if branches around them are
        portability changes, and are left out."""
        directives = {cs.directive(n) for n in cs.walk(self.pre.root) if cs.is_preprocessor_branch(n)}
        pairs = align.pair(self.pre.tests, self.post.tests, lambda t: (t[0].operator, t[0].key()),
                           lambda t: t[0].key(), lambda t: _validator(t[0]) or object(), move=2)
        self.kept_tests = {self.pre.tests[i][0].node.start_byte: self.post.tests[j][0].node.start_byte
                           for j, i in pairs.items()}
        checks = {}
        for j, (atom, cond, stmt) in enumerate(self.post.tests):
            _, atoms, old = checks.setdefault(_span(cond), ((cond, stmt), [], []))
            (old if j in pairs else atoms).append(atom)
        return [Check(cond, stmt, atoms, bool(old)) for (cond, stmt), atoms, old in checks.values()
                if atoms and not any(cs.is_preprocessor_branch(a) and cs.directive(a) not in directives
                                     for a in cs.ancestors(cond))]

    def patterns(self):
        return self.type_one() + self.type_two() + self.resized()

    def resized(self):
        """Calls that get a size the fix computes differently: `alloc(n)` -> `alloc(n + 1)`,
        `alloc(MAX(n, m))` or `skip(4 * (int64_t) n)`, in the argument itself or in the variable
        passed. The rule is type II: the old size was too small (or too large) for this call."""
        found = []
        for call in self.post.calls:
            old = self.before.get(call.start_byte)
            if old is None or not cs.takes_size(cs.callee_name(call)):
                continue
            changed = [(i, was, now, self._resize(was, now)) for i, (was, now) in
                       enumerate(zip(cs.argument_nodes(old), cs.argument_nodes(call), strict=False))]
            changed = [c for c in changed if c[3]]
            # A smaller allocation repairs nothing: `alloc(a, b * 4)` -> `alloc(a * b, 4)`
            smaller = any(c[3].get("operator") == ">" for c in changed)
            if changed and not (smaller and cs.is_allocation(cs.callee_name(call))):
                found.append(_resized_pattern(call, [(i, now, cs.operands(was), rule, ())
                                                     for i, was, now, rule in changed]))
        changed = [(now, self._resize(was.value, now.value), was.value)
                   for was, now in self._changed_assignments()
                   # `size = 255;` -> `size = 256;` doesn't say what the size has to hold
                   if not (cs.is_literal(was.value) and cs.is_literal(now.value))]
        for now, rule, was in [*changed, *((now, rule, now.value) for now, rule in self._added_to())]:
            if not rule:
                continue
            arithmetic = {op for _, inside in cs.operands(now.value) for op in inside} & cs.ARITHMETIC
            start = {now.target: arithmetic}
            rest = [(now.node.end_byte, self.post.root.end_byte)]
            for call, uses in self._uses_after(start, rest, now.node):
                name = cs.callee_name(call)
                if cs.takes_size(name) and not (rule.get("operator") == ">" and cs.is_allocation(name)):
                    index, node, _, shape = uses[0]
                    if cs.bare(node) != now.target:  # computed further: no longer the same value
                        rule = {k: v for k, v in rule.items() if k != "operator"}
                    found.append(_resized_pattern(call, [(index, node, cs.operands(was), rule, shape)]))
                    break
        return found

    def _resize(self, was, now):
        if cs.norm(cs.text(was)) == cs.norm(cs.text(now)):
            return None
        rule = {"kind": "size", "condition": cs.text(now), "replaces": cs.text(was), "line": cs.line(now),
                "on_failure": None}
        if sizes.widened(was, now):
            return {**rule, "kind": "widened"}
        if any(self._is_address(n) for side in (was, now) for n, _ in cs.operands(side)):
            return None
        operator = sizes.direction(was, now, sizes.definitions(was, self.pre, self.post),
                                   sizes.definitions(now, self.post, self.pre))
        return {**rule, "operator": operator} if operator else None

    def _is_address(self, node):
        """Is the value a pointer: `p`, or `*b` of a `char **b`? `p + 1` is not a larger size."""
        code = cs.bare(node)
        name = code.lstrip("*")
        return self.post.pointers.get(name, 0) > len(code) - len(name)

    def _changed_assignments(self):
        """(old, new) for the variables the fix computes differently."""
        old, new = ([a for a in code.assignments if a.value is not None and not a.update]
                    for code in (self.pre, self.post))
        pairs = align.pair(old, new, lambda a: (a.target, cs.norm(cs.text(a.value))), lambda a: a.target)
        return [(old[i], new[j]) for j, i in sorted(pairs.items())]

    def _added_to(self):
        """(assignment, rule) for the sizes the fix adds something to: `size += extra;`."""
        pairs = align.pair(self.pre.assignments, self.post.assignments,
                           lambda a: cs.norm(cs.text(a.node)), lambda a: (a.target, a.update))
        for j, now in enumerate(self.post.assignments):
            if j not in pairs and now.update and now.value is not None \
                    and cs.text(now.node.child_by_field_name("operator")) == "+=" \
                    and any(a.target == now.target and a.value is not None and not a.update
                            for a in self.pre.assignments):
                yield now, {"kind": "size", "condition": f"{now.target} + {cs.text(now.value)}",
                            "replaces": now.target, "line": cs.line(now.node), "on_failure": None,
                            "operator": "<"}

    def type_one(self):
        """Calls whose return value or output argument the fix starts to check."""
        found = []
        for check in self.checks:
            for atom in check.atoms:
                checked = self._checked_call(check, atom)
                if checked and not self._only_a_condition(check, atom, checked):
                    found.append(_type_one_pattern(check, atom, self._polarity(check, atom), *checked))
        return found

    def _checked_call(self, check, atom):
        checked = self.post.checked_value(atom)
        if checked is None or _is_parsing(atom):
            return None
        call, value, _, operator, other = checked
        old, name = self.before.get(call.start_byte), cs.callee_name(call)
        if old is None or cs.is_arithmetic(name) or cs.is_measure(name) or cs.is_release(name) \
                or cs.is_comparison(name):
            return None
        if check.statement.type != "if_statement":
            if operator not in ("==", "!=") and self._varies(other):
                return None  # `i < count(x)`: a loop bound
        elif (self._guard(check, atom)[0] or {}).get("kind") == "clamp":
            return None  # the code accepts every value, and repairs it for a later call (type II)
        if operator in ("==", "!=") and self._is_variable(other) and \
                _same_argument(call, other) is None:
            return None  # `if (tmp == image)` asks which one it is, not whether the call worked
        if self._is_cleanup(check, atom):
            return None
        return None if self._checked_before(old, value, atom, operator, other) else checked

    def _is_cleanup(self, check, atom):
        """`if (p != NULL) p = release(p);`, added by the fix, plugs a leak. It doesn't say that
        the call that made p has to be checked."""
        if check.statement.type != "if_statement" or not self.post.is_null_test(atom):
            return False
        body = check.statement.child_by_field_name("consequence")
        return self._polarity(check, atom) == "success" and bool(cs.calls(body)) and all(
            cs.is_release(cs.callee_name(c)) and c.start_byte not in self.before for c in cs.calls(body))

    def _only_a_condition(self, check, atom, checked):
        """In `if (n != 0 && n > max) fail;`, n != 0 is not the failure: another test of n is."""
        joined = "||" if self._polarity(check, atom) == "failure" else "&&"
        return atom.is_zero_test() and not atom.alone_implies(joined) and any(
            (self.post.checked_value(a) or [None])[0] == checked[0] for a in check.atoms if a is not atom)

    def _is_variable(self, node):
        node = cs.strip(node)
        return node.type == "identifier" and not self.post.is_constant(cs.text(node))

    def _checked_before(self, old_call, value, new_atom, operator, other):
        """Did the old code already test this value of this very call the same way, at this point?
        Its return value and what it writes through an argument are different values."""
        for atom, _, _ in self.pre.tests:
            checked = self.pre.checked_value(atom)
            if checked is None or checked[:2] != (old_call, value) or \
                    self.kept_tests.get(atom.node.start_byte, 0) > new_atom.node.start_byte:
                continue
            if _test_key(*checked[3:]) == _test_key(operator, other):
                return True
            # `if (r)` -> `if (r != OK)`: the fix rewrote the test, it didn't add one
            same_kind = {operator, checked[3]} <= {"==", "!=", "truth", "!"}
            if same_kind and atom.node.start_byte not in self.kept_tests:
                return True
        return False

    def _polarity(self, check, atom):
        """Does the check's condition describe the failure (`if (bad) return;`) or the success
        (`if (good) { use }`)?"""
        stmt = check.statement
        if stmt.type != "if_statement":
            return "success"  # a loop goes on while all is well
        body, other = stmt.child_by_field_name("consequence"), stmt.child_by_field_name("alternative")
        leaves = cs.has_exit(body)
        if not leaves and self._replaces_side(body, atom):
            return "failure"  # `if (n > max) n = max;`
        if not leaves and self._over_limit(atom) and cs.assigned_in(body) & set(self._terms(atom)):
            return "failure"  # `if (used + n > sizeof(buf)) { flush(buf); used = 0; }`
        if other is not None and cs.has_exit(other) and not leaves:
            return "success"
        # `if (ok && p) use(p);`: p shows that the body is the good case, for ok too
        together = [a for a in cs.atoms(check.condition) if a.alone_implies("&&")] \
            if atom.alone_implies("&&") and not leaves else [atom]
        used = any(self._uses(body, side) for a in together for side in (a.left, a.right) if side is not None)
        wraps = not check.replaces and self._has_old_code(body)
        if leaves:
            not_null = self.post.is_null_test(atom) and atom.operator in ("!=", "truth")
            return "success" if not_null and (used or wraps) else "failure"
        return "success" if used or wraps else "failure"

    def _replaces_side(self, body, atom):
        """Does the body only replace one side of the comparison by the other? `if (n > max)
        n = max;`, or with a copy: `len = n; if (n > max) len = max;`."""
        inside = [a for a in self.post.assignments if _inside(a.node, _span(body))]
        if atom.right is None or len(inside) != 1 or inside[0].value is None:
            return False
        target, sides = inside[0].target, [cs.bare(atom.left), cs.bare(atom.right)]
        before = [a for a in self.post.assignments if a.target == target and a.value is not None
                  and a.node.end_byte <= atom.node.start_byte]
        replaced = target if target in sides else cs.bare(before[-1].value) if before else None
        if replaced not in sides:
            return False
        other = sides[1 - sides.index(replaced)]
        return any(cs.bare(n) == other for n, _ in cs.operands(inside[0].value))

    def _over_limit(self, atom):
        return atom.operator in (">", ">=") and not self._varies(atom.right) and not atom.is_zero_test() \
            and cs.bare(atom.right) not in ("0", "1", "-1")

    def _uses(self, body, node):
        """Does the code work with this value (not only replace or report it)?"""
        node = cs.strip(node)
        if node.type not in cs.TERM_TYPES or node.type == "call_expression" or \
                (node.type == "identifier" and self.post.is_constant(cs.text(node))):
            return False
        term = cs.bare(node)
        for n in cs.walk(body):
            if n.type != node.type or cs.bare(n) != term:
                continue
            up = [n, *cs.ancestors(n)]
            up = up[:next(i for i, a in enumerate(up) if cs.is_statement(a)) + 1]
            # only `n = 1;` replaces n: `n->flags = 1;` works with it
            replaced = any(a.type == "assignment_expression"
                           and cs.bare(a.child_by_field_name("left")) == term
                           and _inside(n, _span(a.child_by_field_name("left"))) for a in up)
            reported = any(a.type == "call_expression" and cs.is_reporting(cs.callee_name(a)) for a in up)
            if not replaced and not reported and up[-1].type != "return_statement":
                return True
        return False

    def _has_old_code(self, body):
        """Does the body hold statements from before the fix? `status = False;` alone doesn't count:
        error handling is made of such statements."""
        for n in cs.walk(body):
            if n.type != "expression_statement" or not n.named_child_count:
                continue
            inner = n.named_children[0]
            if inner.type == "assignment_expression" and not self._works(inner):
                continue
            if inner.type == "call_expression" and cs.is_reporting(cs.callee_name(inner)):
                continue
            if self.pre.statements[cs.norm(cs.text(n))]:
                return True
        return False

    def _works(self, assignment):
        right = cs.strip(assignment.child_by_field_name("right"))
        return right.type not in cs.LITERALS and (right.type != "identifier"
                                                  or not self.post.is_constant(cs.text(right)))

    def type_two(self):
        """Calls the fix protects with a new check on their arguments."""
        found = []
        for check in self.checks:
            if check.statement.type != "if_statement":
                continue
            rules = {}
            protected = [(atom, *p) for atom in check.atoms for p in self._protected(check, atom)]
            harm = max((p[1] for p in protected), default=0)
            for _, score, guard, call, critical, requires in protected:
                if score == harm:  # other tests of this condition point at a more dangerous call
                    rule = rules.setdefault(call.start_byte, _type_two_pattern(call, guard))
                    _add_critical(rule["critical_args"], critical)
                    if requires:
                        rule["guard"].setdefault("requires", []).append(requires)
            found += rules.values()
        return found

    def _protected(self, check, atom):
        """The call one new test is really about: (score, guard, call, critical argument, requirement).

        Many later calls may mention a checked name. The check is about the one where a bad value
        does harm: where it goes through arithmetic (`maxlen - 1` for `maxlen == 0`) or is a size
        or length. Without such a call it is the first one that gets the value, but only if the
        check isn't already explained by the call the value came from (type I)."""
        if _is_parsing(atom):
            return
        guard, region = self._guard(check, atom)
        if guard is None:
            return
        from_call = self._checked_call(check, atom) is not None
        terms = self._terms(atom)
        if guard["kind"] == "clamp":
            replaced = cs.assigned_in(check.statement.child_by_field_name("consequence"))
            kept = terms if replaced & set(terms) else {}
            terms = {**kept, **{t: "value" for t in replaced}}
        elif self.post.is_null_test(atom):
            # A NULL check is about the call that made the pointer. It only says something about the
            # call that takes the pointer if it is wrapped around that call, or if the result was
            # checked before and the pointer can still be NULL here.
            rechecked = self.post.checked_value(atom) is not None and atom.operator in ("==", "!")
            if from_call or not (guard["kind"] == "enclosing" or rechecked):
                return
        best, best_score = [], None
        for call, uses in self._uses_in(check, atom, terms, guard, region):
            if self.post.is_null_test(atom):
                uses = [u for u in uses if cs.bare(u[1]) in terms]
            uses = [u for u in uses if any(terms.get(t) == "value" for t in u[2])] or uses
            if not uses:
                continue
            risky = any(shape for _, _, _, shape in uses)
            sized = cs.takes_size(cs.callee_name(call))
            score = (risky + sized, len({t for _, _, ts, _ in uses for t in ts if terms.get(t) != "bound"}))
            if best_score is None or score > best_score:
                best, best_score = [(call, uses)], score
        if not best or best_score[1] == 0:
            return
        if best_score[0] == 0 and (from_call or self._used_in_condition(check, atom, terms)):
            return
        for call, uses in best:
            for index, node, ts, shape in uses:
                critical = _critical(index, sorted(ts), node, {*shape, *self._old_shape(call, index)})
                yield best_score[0], guard, call, critical, self._requirement(check, atom, guard, call, index)

    def _uses_in(self, check, atom, terms, guard, region):
        """The calls in the region that use a checked value. If there is none and the check leaves
        the function, the calls that take it as a size after the block the check is in."""
        shapes = self._first_shapes(atom, terms)
        found = list(self._uses_after(shapes, region, check.statement))
        leaves = cs.leaves_function(check.statement.child_by_field_name("consequence"))
        if found or guard["kind"] != "early-exit" or not leaves:
            return found
        end = max((a.end_byte for a in cs.ancestors(check.statement) if a.type == "compound_statement"),
                  default=check.statement.end_byte)
        later = self._uses_after(shapes, [(check.statement.end_byte, end)], check.statement)
        return [(call, uses) for call, uses in later
                if cs.takes_size(cs.callee_name(call))]

    def _old_shape(self, call, index):
        """The arithmetic the argument had before the fix. A checked multiplication helper often
        replaces it: `alloc(n * 4)` -> `if (mul(n, 4, &size)) return; alloc(size)`."""
        old, new = cs.argument_nodes(self.before[call.start_byte])[index], cs.argument_nodes(call)[index]
        return cs.arg_shape(old) if cs.bare(old) != cs.bare(new) else []

    def _guard(self, check, atom):
        """(guard, calls and assignments that only run, or run with a safe value, after the test)."""
        body = check.statement.child_by_field_name("consequence")
        other = check.statement.child_by_field_name("alternative")
        polarity = self._polarity(check, atom)
        guard = {"kind": "early-exit", "condition": cs.text(check.condition),
                 "line": cs.line(check.condition), "on_failure": None}
        after = [(check.statement.end_byte, s.end_byte) for s in _following(check.statement)[-1:]]
        rest = (atom.node.end_byte, check.condition.end_byte)
        if polarity == "success":
            region = [rest] if atom.alone_implies("&&") else []
            if other is not None and cs.has_exit(other):
                return {**guard, "on_failure": cs.summarize_branch(other)}, [*region, _span(body), *after]
            return {**guard, "kind": "enclosing"}, [*region, _span(body)]
        region = [rest] if atom.alone_implies("||") else []
        if cs.has_exit(body):
            return {**guard, "on_failure": cs.summarize_branch(body)}, [*region, *after]
        if not self.post.is_null_test(atom) and self._is_clamp(body, atom):
            return {**guard, "kind": "clamp"}, after
        if other is not None:
            return {**guard, "kind": "enclosing", "on_failure": cs.summarize_branch(body)}, \
                [*region, _span(other)]
        return None, []

    def _is_clamp(self, body, atom):
        """`if (n > max) n = max;`: the body only replaces the bad value by the bound."""
        targets = cs.assigned_in(body)
        sides = {cs.bare(side) for side in (atom.left, atom.right) if side is not None}
        values = sides | set(self._terms(atom))
        assigned = [a for a in self.post.assignments if _inside(a.node, _span(body)) and a.value is not None]
        return bool(targets) and any(cs.bare(a.value) in values or a.target in values for a in assigned)

    def _terms(self, atom):
        """The values a test checks: {code: "value" or "bound"}. Constants are left out, and so
        are macros and enumerators."""
        found = {}
        sides = [atom.left] if atom.right is None else [atom.left, atom.right]
        predicate = cs.strip(atom.left)
        if predicate.type == "call_expression" and (
                cs.is_validator(cs.callee_name(predicate)) and not self._varies(atom.right)):
            sides = cs.argument_nodes(predicate)
        for side in sides:
            role = "bound" if side is atom.right and found else "value"
            for node, _ in cs.operands(side):
                if node.type == "pointer_expression" and cs.text(node).startswith("&"):
                    node = cs.strip(node.child_by_field_name("argument"))  # `mul(a, b, &size)`
                inner = {cs.bare(node)} if node.type in cs.TERM_TYPES else cs.terms(node)
                for term in inner:
                    if not self.post.is_constant(term):
                        found.setdefault(term, role)
        return found

    def _varies(self, node):
        if node is None or node.type == "sizeof_expression":
            return False
        if node.type == "identifier":
            return not self.post.is_constant(cs.text(node))
        return any(self._varies(child) for child in node.named_children)

    def _first_shapes(self, atom, terms):
        """{checked term: arithmetic it already went through}. In `size = n * 4; if (size < n) fail;`
        the test detects an overflow of the multiplication, which is a part of the rule."""
        shapes = {t: set() for t in terms}
        for side in (atom.left, atom.right):
            source = self.post.writer(side, atom.node.start_byte) if side is not None else None
            if source is None or source.value is None:
                continue
            other = atom.right if side is atom.left else atom.left
            parts = dict((cs.bare(n), arithmetic) for n, arithmetic in cs.operands(source.value))
            if other is not None and cs.bare(other) in parts and cs.bare(side) in shapes:
                shapes[cs.bare(side)] = set(parts[cs.bare(other)]) & cs.ARITHMETIC
        return shapes

    def _uses_after(self, shapes, region, start):
        """(call, [(index, argument node, checked terms, arithmetic)]) for the old calls in the
        region that get one of the terms, directly or through variables computed from it. start is
        the check or assignment before the region: code in other branches than that one is left out."""
        origin = {t: ({t}, frozenset(shape)) for t, shape in shapes.items()}
        events = [(c.start_byte, c, None) for c in self.post.calls if _in_region(c, region)]
        events += [(a.node.end_byte, None, a) for a in self.post.assignments if _in_region(a.node, region)]
        for _, call, assignment in sorted(events, key=lambda e: e[0]):
            if not cs.reaches(start, call or assignment.node):
                continue
            if assignment is not None:
                self._follow(assignment, origin)
                continue
            name = cs.callee_name(call)
            if not cs.is_top_call(call) or call.start_byte not in self.before \
                    or cs.is_reporting(name) or cs.is_arithmetic(name):
                continue
            uses = []
            for index, node in enumerate(cs.argument_nodes(call)):
                sources, shape = _derived(node, origin)
                if sources:
                    uses.append((index, node, sources, shape))
            if uses:
                yield call, uses

    @staticmethod
    def _follow(assignment, origin):
        """Update where values come from: `size = n * 4;` makes size depend on n."""
        target = assignment.target
        value = assignment.value
        sources, shape = _derived(value, origin) if value is not None else (set(), set())
        if assignment.update:
            if target in origin or sources:
                old_sources, old_shape = origin.get(target, (set(), frozenset()))
                origin[target] = (old_sources | sources, old_shape | shape)
        elif sources:
            origin[target] = (sources, frozenset(shape))
        else:
            origin.pop(target, None)

    def _used_in_condition(self, check, atom, terms):
        """`n > 0 && name[n - 1] == '/'`: the test protects the rest of its own condition."""
        for node in cs.walk(check.condition):
            if node.start_byte < atom.node.end_byte or node.type not in ("subscript_expression",
                                                                         "binary_expression"):
                continue
            field = "index" if node.type == "subscript_expression" else "right"
            operator = node.child_by_field_name("operator")
            if operator is not None and cs.text(operator) not in "/%-+*":
                continue
            inner = node.child_by_field_name(field)
            if any(cs.bare(value) in terms for value, _ in cs.operands(inner)):
                return True
        return False

    def _requirement(self, check, atom, guard, call, index):
        """The failure as a simple comparison of one argument, if the condition is that simple."""
        success = self._polarity(check, atom) == "success"
        if not atom.alone_implies("&&" if success else "||"):
            return None
        argument = cs.argument_nodes(call)[index]
        operator, right = (cs.NEGATED[atom.operator] if success else atom.operator), atom.right
        left = atom.left
        if right is not None and cs.bare(right) == cs.bare(argument):
            left, operator, right = right, cs.FLIPPED[operator], left
        if cs.bare(left) != cs.bare(argument) or right is not None and cs.bare(right) == cs.bare(left):
            return None  # `n != (size_t) n` tests a conversion, which the operands alone don't show
        if right is None:
            return _requires(index, {"!": "==", "truth": "!="}[operator], "0", "constant")
        return self._bound(index, operator, right, call)

    def _bound(self, index, operator, node, call):
        code = cs.bare(node)
        others = [cs.bare(a) for a in cs.argument_nodes(call)]
        if code in others and others.index(code) != index and self._varies(node):
            return _requires(index, operator, cs.text(node), "argument", others.index(code))
        constant = not self._varies(node) and all(
            n.type != "call_expression" for n in cs.walk(node))
        return _requires(index, operator, code if constant else cs.text(node),
                         "constant" if constant else "expression")


def _requires(index, operator, text, kind, other=None):
    return {"index": index, "operator": operator, "bound": {"kind": kind, "text": text, "index": other}}


def _derived(expression, origin):
    """(checked terms an expression is computed from, arithmetic they go through)."""
    sources, shape = set(), set()
    for node, arithmetic in cs.operands(expression):
        known = origin.get(cs.bare(node))
        if known:
            sources |= known[0]
            shape |= known[1] | (set(arithmetic) & cs.ARITHMETIC)
    return sources, shape


def _is_parsing(atom):
    """`*p == '%'` reads input; it says nothing about which values a call accepts."""
    return any(side is not None and cs.strip(side).type in ("char_literal", "string_literal")
               for side in (atom.left, atom.right))


def _validator(atom):
    """What makes two calls of a validating helper the same test when their arguments were renamed."""
    call = cs.strip(atom.left)
    if call.type == "call_expression" and cs.is_validator(cs.callee_name(call)):
        return cs.callee(call), atom.operator, len(cs.argument_nodes(call))
    return None


def _test_key(operator, other):
    order = ("order", operator in ("<", ">="))
    if other is None or cs.bare(other) in ("0", "NULL", "nullptr"):
        return ("zero",) if operator in ("==", "!=", "truth", "!") else (order, "0")
    kind = "equal" if operator in ("==", "!=") else order
    return kind, cs.bare(other)


def _same_argument(call, node):
    """Index of the call's argument that is this expression, casts aside, or None."""
    if cs.is_literal(cs.strip(node)):
        return None
    codes = [cs.bare(a) for a in cs.argument_nodes(call)]
    return codes.index(cs.bare(node)) if cs.bare(node) in codes else None


def _type_one_pattern(check, atom, polarity, call, value, variable, operator, other):
    """The rule in terms of the failure: the value is on the left, and the comparison holds when
    the call failed."""
    failed = operator if polarity == "failure" else cs.NEGATED[operator]
    if other is None:
        compared_to = None
    elif _same_argument(call, other) is not None:
        compared_to = {"kind": "argument", "index": _same_argument(call, other), "text": cs.text(other)}
    elif cs.is_literal(other):
        compared_to = {"kind": "constant", "text": cs.text(other)}
    else:
        compared_to = {"kind": "expression", "text": cs.text(other)}
    branch = None
    if check.statement.type == "if_statement":
        failing = "consequence" if polarity == "failure" else "alternative"
        branch = check.statement.child_by_field_name(failing)
    return {
        "type": "I",
        "callee": cs.callee_name(call),
        "call": {"line": cs.line(call), "text": cs.text(call)},
        "check": {"value": value, "condition": cs.text(check.condition), "line": cs.line(check.condition),
                  "variable": variable, "operator": failed, "compared_to": compared_to,
                  "polarity": polarity, "on_failure": cs.summarize_branch(branch)},
    }


def _type_two_pattern(call, guard):
    return {"type": "II", "callee": cs.callee_name(call),
            "call": {"line": cs.line(call), "text": cs.text(call)},
            "guard": dict(guard), "critical_args": []}


def _resized_pattern(call, changes):
    """A type II rule for the sizes the fix corrected in one call. requires compares the old size
    with the new one. changes: (index, argument, old operands, rule, arithmetic) per argument."""
    guard = {k: v for k, v in changes[0][3].items() if k != "operator"}
    requires = [_requires(index, rule["operator"], rule["condition"], "expression")
                for index, _, _, rule, _ in changes if "operator" in rule]
    if requires:
        guard["requires"] = requires
    return {**_type_two_pattern(call, guard), "critical_args": [
        _critical(index, sorted({cs.bare(n) for n, _ in old if not cs.is_constant_expr(n)
                                 and n.type != "sizeof_expression"}), node, shape)
        for index, node, old, _, shape in changes]}


def _add_critical(criticals, new):
    """Add a checked argument to a rule; several tests of one argument become one entry."""
    old = next((c for c in criticals if c["index"] == new["index"]), None)
    if old is None:
        criticals.append(new)
        criticals.sort(key=lambda c: c["index"])
        return
    old["checked"] = sorted({*old["checked"], *new["checked"]})
    old["shape"] = sorted({*old["shape"], *new["shape"]})
    if "factors" in old or "factors" in new:
        old["factors"] = max(old.get("factors", 0), new.get("factors", 0))


def _inside(node, span):
    return span[0] <= node.start_byte and node.end_byte <= span[1]


def _in_region(node, region):
    return any(_inside(node, span) for span in region)


def select_fix(cve_dir):
    """Return (patterns, reason): the call-site patterns of one CVE fix, or why there are none."""
    patterns, saw_function, saw_new_condition = [], False, False
    for info, function, pre, post in fix_functions(cve_dir):
        saw_function = True
        fix = FunctionFix(pre, post)
        saw_new_condition |= bool(fix.checks)
        offset = _line_offset(cve_dir, info, post)
        for pattern in _dedupe(fix.patterns()):
            for key in ("call", "check", "guard"):
                if key in pattern and offset:
                    pattern[key]["line"] += offset
            patterns.append({"cve": info["cve"], "commit": info["commit"], "file": info["file"],
                             "function": function["name"], **pattern})
    patterns = _group(patterns)
    if patterns:
        return patterns, None
    if not saw_function:
        return [], "no changed function"
    if not saw_new_condition:
        return [], "no new check"
    return [], "no existing call depends on the new check"


def select(collect_dir, out_dir, exits=()):
    """Run the select stage on every fix collected in stage 1. exits: the project's own calls
    that never return (csyntax.exit_names), so `if (bad) ERREXIT(...)` counts as a guard."""
    cs.set_exits(exits)
    final = collect_dir / "analyzer" / "final"
    out_dir.mkdir(parents=True, exist_ok=True)
    all_patterns, rows = [], []
    for cve_dir in sorted(p for p in final.iterdir() if (p / "info.json").exists()):
        try:
            patterns, reason = select_fix(cve_dir)
        except (OSError, ValueError, KeyError) as e:
            patterns, reason = [], f"error: {e}"
        for n, pattern in enumerate(patterns, 1):
            pattern["id"] = f"{pattern['cve']}#{n}"
        all_patterns += patterns
        types = "+".join(sorted({p["type"] for p in patterns}))
        callees = ",".join(sorted({p["callee"] for p in patterns}))
        rows.append((cve_dir.name, "call-site" if patterns else "out of scope", types, callees, reason or ""))

    ordered = sorted(all_patterns, key=lambda p: p["id"])
    (out_dir / "patterns.json").write_text(
        json.dumps([{"id": p.pop("id"), **p} for p in ordered], indent=1) + "\n")
    (out_dir / "fixes.tsv").write_text("cve\tverdict\ttype\tcallees\treason\n"
                                       + "".join("\t".join(r) + "\n" for r in rows))
    return rows, ordered


def _critical(index, checked, node, shape=()):
    """A checked argument: what the check looks at, and the arithmetic it protects. shape adds the
    arithmetic of the variables the argument was computed from."""
    entry = {"index": index, "checked": checked, "shape": sorted({*cs.arg_shape(node), *shape})}
    if "*" in entry["shape"]:
        entry["factors"] = cs.variable_factors(node)
    return entry


def _output_index(call, term, out_params):
    """Index of the argument the call writes term through: `f(&term)`, or `f(p)` for term `*p`
    when p is a pointer parameter of the caller (an output the caller passes on)."""
    args = call.child_by_field_name("arguments")
    for i, arg in enumerate(a for a in args.named_children if a.type != "comment"):
        if arg.type == "pointer_expression" and cs.text(arg.child_by_field_name("operator")) == "&":
            if term == cs.norm(cs.text(arg.child_by_field_name("argument"))):
                return i
        elif term.startswith("*") and term[1:].strip("()") == cs.norm(cs.text(arg)) in out_params:
            return i
    return None


def _span(node):
    return node.start_byte, node.end_byte


def _following(stmt):
    siblings, after = [], stmt.next_named_sibling
    while after is not None:
        if after.type != "comment":
            siblings.append(after)
        after = after.next_named_sibling
    return siblings


def _dedupe(patterns):
    seen, result = set(), []
    for p in patterns:
        key = (p["type"], p["callee"], p["call"]["line"],
               p.get("check", {}).get("line") or p.get("guard", {}).get("line"))
        if key not in seen:
            seen.add(key)
            result.append(p)
    return result


def _shape(pattern):
    """What makes two patterns the same rule: the callee and what its use needs."""
    if pattern["type"] == "I":
        check = pattern["check"]
        compared = check["compared_to"] or {}
        return ("I", pattern["callee"], tuple(check["value"].values()), check["operator"],
                compared.get("kind"), compared.get("index", cs.norm(compared.get("text", ""))))
    # A check, a clamp and a corrected size are different rules, with a different guard.
    kind = pattern["guard"]["kind"]
    return "II", pattern["callee"], kind if kind in ("clamp", "size", "widened") else "check"


def _group(patterns):
    """Merge patterns with the same shape; each call site they came from becomes an example."""
    groups = {}
    for p in patterns:
        key = _shape(p) + (p["cve"],)
        example = {k: p.pop(k) for k in ("function", "call", "check", "guard") if k in p}
        group = groups.setdefault(key, {**p, **example, "examples": []})
        group["examples"].append(example)
        if p["type"] == "II" and group is not None and group.get("critical_args") is not p["critical_args"]:
            # Same callee guarded by several checks: the union of the arguments they check.
            merged = {a["index"]: a for a in group["critical_args"]}
            for a in p["critical_args"]:
                if a["index"] in merged:
                    old = merged[a["index"]]
                    merged[a["index"]] = {**old, "checked": sorted(set(old["checked"]) | set(a["checked"])),
                                          "shape": sorted(set(old["shape"]) | set(a["shape"]))}
                    if "factors" in old or "factors" in a:
                        merged[a["index"]]["factors"] = max(old.get("factors", 0), a.get("factors", 0))
                else:
                    merged[a["index"]] = a
            group["critical_args"] = [merged[i] for i in sorted(merged)]
    for group in groups.values():
        # The rule (check or guard) stays on the pattern, from its first example; more call
        # sites the same rule was learned from are listed in examples.
        if len(group["examples"]) == 1:
            group.pop("examples")
    return list(groups.values())


def _line_offset(cve_dir, info, function_code):
    """Line of the function in the fixed file, so pattern lines point into the real file."""
    post_file = cve_dir / ("post" + Path(info["file"]).suffix)
    try:
        index = post_file.read_text(errors="replace").find(function_code.strip())
    except OSError:
        return 0
    return post_file.read_text(errors="replace")[:index].count("\n") if index >= 0 else 0
