"""Stage 5: find a fuzzing harness whose input reaches a finding's function.

In order of preference:
1. a harness the project already has (a file defining LLVMFuzzerTestOneInput) from which the
   call graph reaches the function;
2. a generated harness for a public function that takes a buffer, `f(int size, void *data)`,
   and reaches the function;
3. otherwise a skeleton for a person (or an LLM) to complete.

Reaching is decided on the call graph by name, so calls through function pointers are
missed; the replay after fuzzing measures what was really reached.
"""

import binascii
import functools
import json
import re
import shutil
from collections import deque
from pathlib import Path

from . import csyntax

FUZZ_ENTRY = "LLVMFuzzerTestOneInput"
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}
MAX_SEED_BYTES = 1 << 20
MAX_SEEDS = 64
MAX_GENERATED = 3
EMPTY_SEED = b"\0" * 64
SUFFIX_ALIASES = {"jpg": "jpeg", "tif": "tiff", "lzh": "lha"}


class CallGraph:
    def __init__(self, functions):
        self.functions = {}
        for f in functions:
            # a name may be defined twice (#ifdef variants, examples): keep every definition
            self.functions.setdefault(f["name"], []).append(f)

    @classmethod
    def load(cls, path):
        return cls(json.loads(Path(path).read_text())["functions"])

    def calls(self, name):
        return sorted({c for f in self.functions.get(name, []) for c in f["calls"]})

    def callbacks(self, name):
        """Functions whose address name takes, as in `entry->decoder = ReadXImage;`. Libraries
        dispatch input to them through pointers (format readers, codec tables), so they run
        whenever the function that registered them did."""
        return sorted({c for f in self.functions.get(name, []) for c in f.get("refs", [])})

    def _successors(self, node):
        """Definitions node calls or registers. A name is resolved to the caller's own file when
        it is defined there, else to the definitions other files can see: not static ones
        (libraries reuse names: a static process_data() in both the encoder and the decoder;
        an example program's static color() is not the library's `color` variable). No one
        calls main."""
        name, i = node
        here = self.functions[name][i]
        for callee in sorted(set(here["calls"]) | set(here.get("refs", [])) - {"main"}):
            defs = self.functions.get(callee, [])
            local = [j for j, d in enumerate(defs) if d.get("file") == here.get("file")]
            visible = local or [j for j, d in enumerate(defs) if not d.get("static")]
            for j in visible or [None]:  # None: called, defined nowhere it can see
                yield callee, j

    def _starts(self, names):
        return [(n, i) for n in names for i in range(len(self.functions.get(n, [])))]

    def path(self, starts, target, file=None):
        """Shortest call chain from one of the start functions to target (the definition in
        file, when given: static functions of different files share names), or None."""
        if target in starts:
            return [target]
        parents, first = self._tree(tuple(starts))
        node = first.get((target, file)) if file is not None else None
        if node is None:
            node = first.get((target, None))
            if file is not None and node is not None and node[1] is not None:
                # the first definition found is in another file: look for this file's, else
                # accept a name defined nowhere (a call the graph could not resolve)
                node = first.get((target, "?undefined"))
        if node is None:
            return None
        chain = []
        while node is not None:
            chain.append(node[0])
            node = parents[node]
        return chain[::-1]

    def _tree(self, starts):
        """Breadth-first tree from starts, cached: every finding asks the same few harnesses.
        Returns parents and, per (name, file) and (name, None), the first node reached."""
        if not hasattr(self, "_trees"):
            self._trees = {}
        if starts not in self._trees:
            nodes = self._starts(starts)
            parents, queue, first = dict.fromkeys(nodes), deque(nodes), {}
            while queue:
                node = queue.popleft()
                name, i = node
                file = self.functions[name][i].get("file") if i is not None else "?undefined"
                first.setdefault((name, file), node)
                first.setdefault((name, None), node)
                if i is None:
                    continue
                for nxt in self._successors(node):
                    if nxt not in parents:
                        parents[nxt] = node
                        queue.append(nxt)
            self._trees[starts] = (parents, first)
        return self._trees[starts]

    def breadth(self, starts):
        """How many functions the start functions reach."""
        return len(self._tree(tuple(starts))[0])

    def callers(self, target):
        """Defined functions that may reach target, with their distance in calls. By name only,
        so a superset of what path() confirms; for ranking candidates cheaply."""
        if not hasattr(self, "_reverse"):
            self._reverse = {}
            for name, defs in self.functions.items():
                for d in defs:
                    for callee in set(d["calls"]) | set(d.get("refs", [])):
                        self._reverse.setdefault(callee, set()).add(name)
        distance, queue = {target: 0}, deque([target])
        while queue:
            name = queue.popleft()
            for caller in self._reverse.get(name, ()):
                if caller not in distance and caller != "main":
                    distance[caller] = distance[name] + 1
                    queue.append(caller)
        return {n: d for n, d in distance.items() if n in self.functions}

    def reachable(self, start):
        """Names of every function start reaches, itself included."""
        seen, stack = set(), self._starts([start])
        while stack:
            node = stack.pop()
            if node not in seen:
                seen.add(node)
                if node[1] is not None:
                    stack.extend(self._successors(node))
        return {name for name, _ in seen} | {start}

    def definition(self, name):
        defs = self.functions.get(name, [])
        return defs[0] if defs else None


@functools.lru_cache(maxsize=4096)
def _lines(path):
    """A source file's lines, read once per run: planning looks at thousands of functions. Only
    a newline ends a line, as in Joern and compilers: splitlines() also splits at form feeds."""
    text = Path(path).read_bytes().decode(errors="replace")
    return [line.removesuffix("\r") for line in text.split("\n")]


@functools.lru_cache(maxsize=8)
def existing_harnesses(src):
    """Harness files of the project: (path relative to src, functions the harness calls)."""
    found = []
    for path in sorted(src.rglob("*")):
        if path.suffix not in SOURCE_SUFFIXES or not path.is_file():
            continue
        names = harness_calls(path)
        if names is not None:
            found.append((str(path.relative_to(src)), names))
    return found


LOCAL_SOURCE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+\.(?:c|cc|cpp|cxx))"', re.M)


def _with_included_sources(path, depth=3):
    """A harness and the source files it includes: a wrapper that sets a macro and includes the
    project's harness (`#define FUZZ_FORMAT X` / `#include "../src/fuzz/format_fuzzer.cc"`)."""
    code = path.read_text(errors="replace")
    if depth:
        for name in LOCAL_SOURCE_RE.findall(code):
            included = path.parent / name
            if included.is_file():
                code += "\n" + _with_included_sources(included, depth - 1)
    return code


@functools.lru_cache(maxsize=1024)
def harness_calls(path):
    """Functions the fuzz entry of a harness file calls, or None if it has no fuzz entry."""
    code = _with_included_sources(path)
    if FUZZ_ENTRY not in code:
        return None
    for node in csyntax.walk(csyntax.parse(code)):
        if node.type == "function_definition" and FUZZ_ENTRY in csyntax.text(
                node.child_by_field_name("declarator")):
            # C++ harnesses call methods: `image.read(blob)` and `Magick::read` are `read`
            names = {re.split(r"\.|->|::", csyntax.callee(c))[-1] for c in csyntax.calls(node)
                     if csyntax.callee(c)}
            return sorted(n for n in names if n)
    return None


# Public functions whose input is one buffer: signature (from Joern) -> how to call them.
BUFFER_SIGNATURES = {
    r"\(int,(const )?void\*\)": "{f}((int)size, (void *)data)",
    r"\((const )?void\*,int\)": "{f}((void *)data, (int)size)",
    r"\((const )?(unsigned char|uint8_t|char|void)\*,(size_t|unsigned int|unsigned long)\)":
        "{f}((void *)data, size)",
    r"\((size_t|unsigned int|unsigned long),(const )?(unsigned char|uint8_t|char|void)\*\)":
        "{f}(size, (void *)data)",
}


BUFFER_NAMES = re.compile(r"(data|buf|buffer|mem|bytes|input|in|src|str|s)", re.I)
SIZE_NAMES = re.compile(r"(size|sz|len|length|n|count|bytes|nbytes)", re.I)


def buffer_call(signature, names=None):
    """How to call a function whose arguments are one buffer and its size, or None.

    Types alone don't tell `load(void *data, int size)` from `crop(void *im, int width)`, so
    with the parameter names known, they must look like a buffer and a size."""
    params = re.sub(r"^[^(]*", "", signature.replace(" *", "*"))
    for pattern, call in BUFFER_SIGNATURES.items():
        if re.fullmatch(pattern, params):
            if names is not None and not _buffer_names(params, names):
                return None
            return call
    return None


def _buffer_names(params, names):
    if len(names) != 2:
        return False
    first_is_pointer = "*" in params.strip("()").split(",")[0]
    buf, size = names if first_is_pointer else names[::-1]
    return bool(BUFFER_NAMES.fullmatch(buf) and SIZE_NAMES.fullmatch(size))


def parameter_names(src, definition):
    """Parameter names from the definition's source: `f(int size, void *data)` -> [size, data]."""
    path = src / definition["file"]
    if not path.is_file():
        return None
    lines = _lines(path)
    text = " ".join(lines[definition["line"] - 1:definition["line"] + 4])
    m = re.search(rf"\b{re.escape(definition['name'])}\s*\(([^)]*)\)", text)
    if not m:
        return None
    return [re.findall(r"\w+", p)[-1] if re.findall(r"\w+", p) else "" for p in m.group(1).split(",")]


def is_static(src, definition):
    """Is the function file-local? Looks at the lines just before its name."""
    path = src / definition["file"]
    if not path.is_file():
        return True
    lines = _lines(path)
    start = max(0, definition["line"] - 3)
    head = " ".join(lines[start:definition["line"]])
    head = head.split(definition["name"])[0] if definition["name"] in head else head
    head = re.split(r"[;}]|\*/|^\s*#.*$", head)[-1]  # only this declaration, not the one before
    return re.search(r"\bstatic\b", head) is not None


def is_entry(src, definition):
    """Can a harness call it? Library functions only: not static, not a program's main."""
    return definition["name"] != "main" and not is_static(src, definition)


def declaring_header(src, name):
    """The project header that declares a function, e.g. src/gd.h for gdImageCreateFromBmpPtr."""
    pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
    for path in sorted(src.rglob("*.h")):
        if pattern.search(path.read_text(errors="replace")):
            return path.relative_to(src)
    return None


def plan(src, graph, function, file=None):
    """Pick or generate a harness that reaches function. Returns a dict describing it."""
    return plans(src, graph, function, file)[0]


def plans(src, graph, function, file=None):
    """Every way to reach function, best first: the project's harnesses, else generated ones,
    else one plan that says what a person has to write. `rank` says how good a match it is
    (smaller is better, equal means the call graph cannot tell them apart)."""
    # the harness named after the function's file first (format_tar.c -> tar_fuzzer: one that
    # takes every format reaches it too, but spends little time on it), then the shortest chain
    ranked = ranked_harnesses(graph, function, existing_harnesses(src), file)
    if ranked:
        return [{"kind": "existing", "file": path, "chain": chain, "rank": rank}
                for rank, path, chain in ranked]

    if function == "main":
        return [{"kind": "program", "code": None,
                 "note": "the call is in a program's main(): fuzz the program itself (not supported yet)"}]

    candidates = []
    distance = graph.callers(function)  # one backward search, not one forward search per function
    for name in sorted(distance, key=lambda n: (distance[n], n)):
        d = graph.functions[name][0]
        call = buffer_call(d.get("signature", ""))
        if call and is_entry(src, d) and buffer_call(d["signature"], parameter_names(src, d)):
            chain = graph.path([name], function, file)  # exact, with file-local resolution
            if chain:
                candidates.append((len(chain), name, chain, call))
                if len(candidates) >= 20:
                    break
    if candidates:
        return [{"kind": "generated", "entry": name, "chain": chain, "rank": (length,),
                 "code": generated_harness(call.format(f=name), declaring_header(src, name))}
                for length, name, chain, call in sorted(candidates)[:MAX_GENERATED]]

    callers = public_callers(src, graph, function)
    return [{"kind": "needed", "entries": callers, "code": skeleton(function, callers, graph)}]


def ranked_harnesses(graph, function, harnesses, file=None):
    """Of (harness, functions it calls) pairs, those that reach function, best first, as
    (rank, harness, chain). Best is: named after the function, then named after its file
    (format_tar.c -> tar_fuzzer: a harness that takes every format reaches it too, but spends
    little time on it), then the shortest chain, then the one that reaches the fewest other
    functions. The path only gives equal ranks a fixed order; verify.choose settles those."""
    file = file or (graph.functions.get(function) or [{}])[0].get("file", "")
    target_words = _words(Path(file).stem)
    ranked = []
    for path, calls in harnesses:
        chain = graph.path(calls, function, file)
        stem = Path(path).stem
        if chain or stem == function:
            rank = (stem != function, -len(target_words & _words(stem)), len(chain or []),
                    graph.breadth(calls))
            ranked.append((rank, path, chain or []))
    return sorted(ranked, key=lambda r: (r[0], str(r[1])))


def best_harness(graph, function, harnesses, file=None):
    """The first of ranked_harnesses as (harness, chain), or None."""
    ranked = ranked_harnesses(graph, function, harnesses, file)
    return ranked[0][1:] if ranked else None


def public_callers(src, graph, function, limit=5):
    """Non-static functions that reach function: where a hand-written harness could start."""
    distance = graph.callers(function)
    found = [n for n in sorted(distance, key=lambda n: (distance[n], n))
             if is_entry(src, graph.functions[n][0])]
    return found[:limit]


def generated_harness(call, header):
    include = f'#include "{Path(header).name}"\n' if header else ""
    return (f"/* Generated by callsite-hunter: feeds the fuzzer's input to {call.split('(')[0]}. */\n"
            f"{include}#include <stddef.h>\n#include <stdint.h>\n\n"
            f"int {FUZZ_ENTRY}(const uint8_t *data, size_t size)\n{{\n"
            f"\t(void){call};  /* the result is leaked on purpose: leak checks are off */\n"
            f"\treturn 0;\n}}\n")


def skeleton(function, callers, graph):
    lines = [f"/* callsite-hunter found no harness that reaches {function}.",
             " * Write one: turn the fuzzer's bytes into the arguments of a public function on",
             " * the way to it, call it, and free what it returns. Functions that reach it:"]
    for name in callers:
        d = graph.definition(name)
        chain = " -> ".join(graph.path([name], function) or [])
        lines.append(f" *   {d.get('signature', '')} {name}   ({d['file']}:{d['line']}; {chain})")
    lines += [" */", "#include <stddef.h>", "#include <stdint.h>", "",
              f"int {FUZZ_ENTRY}(const uint8_t *data, size_t size)", "{",
              "\t/* TODO */", "\treturn 0;", "}", ""]
    return "\n".join(lines)


def seeds(src, harness, out, limit=MAX_SEEDS, given=None):
    """Starting inputs: the given folder (seeds written for a hand-made harness), else the
    harness's own corpus, else project files whose extension appears in the harness or entry
    name (fuzz_bmp_decode -> *.bmp). Returns how many were copied; 0 means the harness has no
    real input to start from, which the caller must report (see empty_seed)."""
    shutil.rmtree(out, ignore_errors=True)  # an earlier run's seeds would count as real ones
    out.mkdir(parents=True)
    words = set(re.findall(r"[a-z0-9]+", _name_words(harness)))
    files = sorted(p for p in given.rglob("*") if p.is_file()) if given else []
    if not files and harness.get("file"):
        base = (src / harness["file"]).parent
        for corpus in base.rglob("*"):
            if corpus.is_dir() and corpus.name.lower() in words:
                files += sorted(p for p in corpus.rglob("*") if p.is_file())
    if not files:
        files = sorted(p for p in src.rglob("*") if p.is_file() and _seed_suffix(p) not in SOURCE_SUFFIXES
                       and _suffix_matches(_seed_suffix(p)[1:].lower(), words))
    copied = 0
    for path in (f for f in files if 0 < f.stat().st_size <= MAX_SEED_BYTES):
        if copied >= limit:
            break
        data = path.read_bytes()
        if path.suffix == ".uu":
            data = uudecode(data)
        if not data.strip(b"\0"):  # nothing in it
            continue
        (out / f"seed{copied:03d}{_seed_suffix(path)}").write_bytes(data)
        copied += 1
    return copied


def empty_seed(out):
    """AFL++ needs one input: zero bytes, only when the user asked to fuzz without real seeds."""
    (out / "seed000").write_bytes(EMPTY_SEED)


def _words(name):
    return set(re.findall(r"[a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower()))


def _seed_suffix(path):
    """The suffix of the file inside: test archives are often uuencoded (x.7z.uu -> .7z)."""
    return Path(path.stem).suffix if path.suffix == ".uu" else path.suffix


def _suffix_matches(suffix, words):
    """bmp matches bmp; rar matches rar5 and iso matches iso9660; 7z matches 7zip."""
    if len(suffix) < 2 or suffix == "h":
        return False
    suffix = SUFFIX_ALIASES.get(suffix, suffix)
    words = words | {w[3:] for w in words if w.startswith("lib")}  # libjpeg -> jpeg
    return any(w == suffix or (w.startswith(suffix) and (w[len(suffix):].isdigit()
                                                          or any(c.isdigit() for c in suffix)))
               for w in words)


def uudecode(data):
    """The file inside a uuencoded text (`begin 644 name` ... `end`), or b"" if there is none."""
    out, inside = bytearray(), False
    for line in data.splitlines():
        if not inside:
            inside = line.startswith(b"begin ")
        elif line.strip() in (b"end", b"`"):
            break
        elif line:
            try:
                out += binascii.a2b_uu(line)
            except binascii.Error:
                # some encoders pad lines differently: decode the length the line claims
                n = (line[0] - 32) & 63
                try:
                    out += binascii.a2b_uu(line[: 1 + (n + 2) // 3 * 4])[:n]
                except binascii.Error:
                    return b""  # not uuencoded after all: not a seed
    return bytes(out)


def _name_words(harness):
    """Words in the harness and entry names: fuzz_bmp_decode, gdImageCreateFromBmpPtr -> bmp."""
    names = [Path(harness.get("file", "")).stem, harness.get("entry", ""), *harness.get("chain", [])[:2]]
    return " ".join(re.sub(r"([a-z])([A-Z])", r"\1 \2", n).replace("_", " ") for n in names).lower()
