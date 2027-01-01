"""Joern backend: parse C/C++ source into a code property graph and export our graph schema."""

import os
import re
import shutil
import subprocess
from pathlib import Path

EXPORT_SCRIPT = Path(__file__).with_name("joern_export.sc")
DEFAULT_HOME = Path.home() / ".local" / "share" / "joern" / "joern-cli"


class JoernError(Exception):
    pass


def joern_home():
    """Where Joern is installed: $JOERN_HOME, ~/.local/share/joern/joern-cli, or on the PATH."""
    if os.environ.get("JOERN_HOME"):
        return Path(os.environ["JOERN_HOME"])
    if (DEFAULT_HOME / "joern").exists():
        return DEFAULT_HOME
    found = shutil.which("joern")
    if found:
        return Path(found).resolve().parent
    raise JoernError("Joern not found: install it (see README) or set JOERN_HOME")


def java_heap():
    """Joern's heap: $JOERN_MEMORY (e.g. 12g), else 60% of the machine's memory. Big projects
    (ImageMagick, FFmpeg) need several GB; the JVM's default is a quarter of the memory."""
    if os.environ.get("JOERN_MEMORY"):
        return os.environ["JOERN_MEMORY"]
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        return f"{max(2, int(total * 0.6 / 2**30))}g"
    except (ValueError, OSError):
        return "4g"


def _run(args, cwd, log_path):
    env = {**os.environ, "JAVA_OPTS": f"{os.environ.get('JAVA_OPTS', '')} -Xmx{java_heap()}".strip()}
    with open(log_path, "a") as log:
        result = subprocess.run(args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, env=env)
    if result.returncode != 0:
        raise JoernError(f"{Path(args[0]).name} failed (exit {result.returncode}); see {log_path}")


SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
CONDITIONAL_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif)\b(.*)$", re.MULTILINE)
FEATURE_RE = re.compile(r"\b(?:HAVE|ENABLE|USE|WITH)_[A-Z0-9_]+\b"
                        r"|\b[A-Z][A-Z0-9_]*_(?:DELEGATE|SUPPORT|SUPPORTED)\b")
PLATFORM_RE = re.compile(r"WIN(?:32|64|DOWS|GDI)|CYGWIN|MINGW|MACOS|APPLE|ANDROID|VMS")


def feature_flags(src_dir):
    """Feature macros the code tests (`#if HAVE_LIBZ`, `#ifdef PNG_DELEGATE`, ...).

    Without a build there is no config.h, so these are all undefined and the code they guard
    is dropped. Defining them all analyses every optional feature. Platform switches such as
    _WIN32 are left alone.
    """
    flags = set()
    for path in src_dir.rglob("*"):
        if path.suffix.lower() in SOURCE_SUFFIXES and path.is_file():
            for condition in CONDITIONAL_RE.findall(path.read_text(errors="replace")):
                flags |= {f for f in FEATURE_RE.findall(condition) if not PLATFORM_RE.search(f)}
    return sorted(flags)


def include_dirs(src_dir):
    """Every folder with header files, so the parser finds the project's own headers."""
    dirs = {p.parent for p in src_dir.rglob("*.h") if p.is_file()}
    return sorted(dirs)


def parse(src_dir, cpg_path, log_path, defines=()):
    """Build the code property graph of a source tree. No build of the project is needed."""
    frontend = []
    for name in defines:
        frontend += ["--define", name if "=" in name else f"{name}=1"]
    for folder in include_dirs(src_dir):
        frontend += ["--include", str(folder.resolve())]
    args = [str(joern_home() / "joern-parse"), str(src_dir.resolve()), "--language", "c",
            "-o", str(cpg_path.resolve())]
    if frontend:
        args += ["--frontend-args", *frontend]
    _run(args, cpg_path.parent, log_path.resolve())


DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+([^\n]*?)[ \t]*(?:/[*/].*)?$",
                       re.MULTILINE)


CONST_RE = re.compile(r"^[ \t]*static[ \t]+const[ \t]+[\w \t]+?[ \t](\w+)[ \t]*=[ \t]*([^;\n{]+);",
                      re.MULTILINE)


# `UINT64_C(5)`, `MY_LITERAL_LL(5)`: macros that only add a suffix to a number
LITERAL_RE = re.compile(r"\b(?:U?INT(?:\d+|MAX)_C|\w*LITERAL\w*)\((\w+)\)")
# stdio.h, limits.h and stdint.h on the 64-bit platform the type sizes are for
TYPE_LIMITS = {"NULL": 0, "EOF": -1, "SIZE_MAX": 2 ** 64 - 1, "SSIZE_MAX": 2 ** 63 - 1,
               "INT_MAX": 2 ** 31 - 1, "INT_MIN": -2 ** 31, "UINT_MAX": 2 ** 32 - 1, "LONG_MAX": 2 ** 63 - 1,
               "ULONG_MAX": 2 ** 64 - 1, "INT32_MAX": 2 ** 31 - 1, "UINT32_MAX": 2 ** 32 - 1,
               "INT64_MAX": 2 ** 63 - 1, "UINT64_MAX": 2 ** 64 - 1}


def constant_macros(src_dir):
    """Names with one fixed value in the whole project: macros #defined to a number or to
    arithmetic on numbers, and `static const` numbers. `#define gdMaxColors 256` ->
    {"gdMaxColors": 256}. A name with different values in different files has none."""
    from ..constants import evaluate
    values, different = dict(TYPE_LIMITS), set()
    for path in src_dir.rglob("*"):
        if path.suffix.lower() in SOURCE_SUFFIXES and path.is_file():
            code = path.read_text(errors="replace")
            for name, body in DEFINE_RE.findall(code) + CONST_RE.findall(code):
                value = evaluate(LITERAL_RE.sub(r"\1", body))
                if value is not None and values.setdefault(name, value) != value:
                    different.add(name)
    return {name: value for name, value in values.items() if name not in different}


def export(cpg_path, callees, out_path, log_path, mode="callers"):
    """Export the functions that call one of the callees and the callees' definitions, in
    callsite-hunter's graph schema. With mode="definitions", only the definitions."""
    workdir = out_path.parent / "joern-workspace"
    workdir.mkdir(parents=True, exist_ok=True)
    _run([str(joern_home() / "joern"), "--script", str(EXPORT_SCRIPT),
          "--param", f"cpgFile={cpg_path.resolve()}", "--param", f"outFile={out_path.resolve()}",
          "--param", "callees=" + (",".join(sorted(callees)) or "-"), "--param", f"mode={mode}"],
         workdir, log_path.resolve())
    shutil.rmtree(workdir, ignore_errors=True)
