"""Stage 5: build the probed source with AFL++ and fuzz it, inside a Docker container.

The container gets no network, limited CPUs and memory, and only the stage's folder. Two
builds of the library:
  asan    AFL++ instrumentation + AddressSanitizer + UndefinedBehaviorSanitizer (fuzzing)
  cmplog  AFL++ CmpLog, which solves magic numbers and checksums in file formats
"""

import hashlib
import itertools
import logging
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

DOCKERFILE = Path(__file__).with_name("fuzz") / "Dockerfile"
IMAGE = "callsite-hunter-fuzz"
# System libraries a project may use; only those installed are linked, and --as-needed drops
# the ones it doesn't use.
LIBS = ("$(for l in z png jpeg freetype fontconfig webp webpmux webpdemux sharpyuv tiff lzma bz2 "
        "zstd lz4 xml2 crypto m pthread stdc++; do "
        "echo 'int main(void){return 0;}' | clang -x c - -l$l -o /dev/null 2>/dev/null "
        "&& printf -- '-l%s ' $l; done)")


class FuzzError(Exception):
    pass


def docker():
    """The docker command, through `sg docker` when the user's group isn't active yet."""
    try:
        if subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
            return ["docker"]
        groups = subprocess.run(["id", "-nG", os.environ.get("USER", "")], capture_output=True, text=True)
        if "docker" in groups.stdout.split():
            if shutil.which("sg"):
                return ["sg", "docker", "-c"]
            raise FuzzError("you are in the docker group, but this session started before that: "
                            "log out and in again (or run `su - $USER`) and retry")
    except FileNotFoundError:
        pass
    raise FuzzError("Docker is not usable: install it and add yourself to the docker group "
                    "(sudo usermod -aG docker $USER), see README")


def _docker(args, **kw):
    base = docker()
    if base[0] == "sg":
        return subprocess.run([*base, shlex.join(["docker", *args])], **kw)
    return subprocess.run([*base, *args], **kw)


def image():
    """Build the fuzzing image once; its tag follows the Dockerfile's content."""
    tag = f"{IMAGE}:{hashlib.sha256(DOCKERFILE.read_bytes()).hexdigest()[:12]}"
    if _docker(["image", "inspect", tag], capture_output=True).returncode != 0:
        log.info("Building the fuzzing image %s (once; downloads AFL++)", tag)
        if _docker(["build", "-t", tag, "-f", str(DOCKERFILE), str(DOCKERFILE.parent)]).returncode != 0:
            raise FuzzError("building the fuzzing image failed")
    return tag


_COUNTER = itertools.count()


def container_memory_mb():
    """Memory for one container: half of the machine's RAM, at most 8 GB, so the desktop and
    other work keep room (a fuzzer that leaks would otherwise squeeze the whole machine)."""
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1 << 20)
    except (ValueError, OSError):
        total = 8192
    return max(1024, min(8192, total // 2))


def instance_memory_mb(jobs):
    """Memory one fuzzer instance may use before ASan stops it (reported as out-of-memory)."""
    return max(512, container_memory_mb() // (jobs + 1))


def run(workdir, script, log_path, cpus=4, memory=None, timeout=None):
    """Run a shell script in the container with workdir mounted at /work. The container is
    stopped if this process is interrupted, so no fuzzer is left running on its own."""
    workdir = Path(workdir).resolve()
    name = f"callsite-hunter-{os.getpid()}-{next(_COUNTER)}"
    args = ["run", "--rm", "--name", name, "--network", "none", "--cpus", str(cpus),
            "--memory", f"{memory or container_memory_mb()}m",
            "--memory-swap", f"{memory or container_memory_mb()}m",  # no swap on top
            "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
            "-v", f"{workdir}:/work", "-w", "/work", image(), "bash", "-euo", "pipefail", "-c", script]
    with open(log_path, "a") as out:
        out.write(f"\n### {script}\n")
        out.flush()
        try:
            result = _docker(args, stdout=out, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired as e:
            _docker(["stop", "-t", "5", name], capture_output=True)
            raise FuzzError(f"the container ran longer than {timeout}s; see {log_path}") from e
        except BaseException:  # Ctrl-C, SIGTERM (see __main__), or anything else: don't leave it running
            _docker(["stop", "-t", "5", name], capture_output=True)
            raise
    if result.returncode != 0:
        raise FuzzError(f"the container failed (exit {result.returncode}); see {log_path}")


# ---------------------------------------------------------------- build

def build_system(src):
    if (src / "CMakeLists.txt").exists():
        return "cmake"
    if (src / "configure").exists() or (src / "configure.ac").exists():
        return "autotools"
    if (src / "Makefile").exists():
        return "make"
    raise FuzzError("no CMakeLists.txt, configure or Makefile: write a build recipe (recipe.sh)")


def default_recipe(src):
    """Shell commands that build the project as static libraries into $BUILD, using $CC and
    $CFLAGS. Written to recipe.sh, which can be edited to add project options."""
    system = build_system(src)
    if system == "cmake":
        return ('cmake -S src -B "$BUILD" -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \\\n'
                '  -DCMAKE_BUILD_TYPE=Debug -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \\\n'
                '  -DENABLE_FUZZERS=OFF -DBUILD_TEST=OFF -DBUILD_TESTS=OFF -DBUILD_PROGRAMS=OFF\n'
                'cmake --build "$BUILD" --parallel "$JOBS"\n')
    if system == "autotools":
        return ('cp -r src "$BUILD/src" && cd "$BUILD/src"\n'
                '[ -x configure ] || autoreconf -fi\n'
                './configure --disable-shared --enable-static\n'
                'make -j"$JOBS"\n')
    return 'cp -r src "$BUILD/src" && make -C "$BUILD/src" -j"$JOBS" CC="$CC" CFLAGS="$CFLAGS"\n'


# UBSan is enabled here rather than with AFL_USE_UBSAN, which appends -fsanitize=undefined after
# our flags. The checks are OSS-Fuzz's, which leaves out three that stop inputs on harmless code:
# function (a callback called through a pointer cast to another function type, a common C idiom),
# nonnull-attribute (memcpy(d, NULL, 0)) and pointer-overflow (NULL + 1 that is never read).
UBSAN = ("-fsanitize=array-bounds,bool,builtin,enum,float-divide-by-zero,integer-divide-by-zero,"
         "null,object-size,return,returns-nonnull-attribute,shift,signed-integer-overflow,"
         "unreachable,vla-bound -fno-sanitize-recover=all")
CFLAGS = "-g -O1 $SAN"

VARIANTS = {
    "asan": f'export AFL_USE_ASAN=1 SAN="{UBSAN}"',
    "cmplog": 'export AFL_LLVM_CMPLOG=1 SAN=""',
}


def build(verify_dir, harnesses, log_path, jobs=4, focus=None):
    """Build the library and each harness in both variants into bin/<harness>[.cmplog].

    harnesses: {name: path of the harness source, relative to verify_dir}
    focus: function names to instrument for coverage (AFL++ allowlist), or None for all

    Returns the names of the harnesses that were built. One that does not compile is left out,
    since others may reach the same findings; the library itself must build.
    """
    recipe = verify_dir / "recipe.sh"
    if not recipe.exists():
        recipe.write_text(default_recipe(verify_dir / "src"))
    allow = ""
    if focus:
        (verify_dir / "allowlist.txt").write_text("".join(f"fun: {f}\n" for f in sorted(focus)))
        allow = "export AFL_LLVM_ALLOWLIST=/work/allowlist.txt"
    for name in harnesses:  # so that a program of an earlier run is not taken for a new one
        for suffix in ("", ".cmplog"):
            (verify_dir / "bin" / f"{name}{suffix}").unlink(missing_ok=True)
    parts = ["mkdir -p bin"]
    for variant, env in VARIANTS.items():
        suffix = "" if variant == "asan" else ".cmplog"
        link = []
        for name, path in harnesses.items():
            includes = " ".join(f"-I{shlex.quote(d)}" for d in harness_includes(verify_dir, path))
            link.append(f'"$CC" $CFLAGS -fsanitize=fuzzer {includes} $(find "$BUILD" -name "*.h" '
                        f'-printf "-I%h\\n" | sort -u) {shlex.quote(str(path))} '
                        f'-Wl,--start-group $(find "$BUILD" -name "*.a") -Wl,--end-group '
                        f'-Wl,--as-needed {LIBS} -o bin/{name}{suffix} '
                        f'|| echo "harness {name} does not build"')
        parts.append(f'( {env}; {allow}\n'
                     f'  export CC=afl-clang-fast CXX=afl-clang-fast++ CFLAGS="{CFLAGS}" CXXFLAGS="{CFLAGS}" '
                     f'JOBS={jobs} '
                     f'BUILD=build/{variant}\n'
                     f'  rm -rf "$BUILD" && mkdir -p "$BUILD"\n'
                     f'  bash -euo pipefail recipe.sh\n  ' + "\n  ".join(link) + "\n)")
    run(verify_dir, "\n".join(parts), log_path, cpus=jobs)
    built = {n for n in harnesses if all((verify_dir / "bin" / f"{n}{s}").exists() for s in ("", ".cmplog"))}
    for name in sorted(set(harnesses) - built):
        log.warning("Harness %s does not build; see %s", name, log_path)
    return built


INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)


def harness_includes(verify_dir, harness):
    """Folders for the project headers a harness includes (`#include "gd.h"` -> src/src). Only
    those: adding every folder lets compatibility headers (msinttypes/stdint.h) shadow the
    system's. Generated headers in the build folder are added separately."""
    src = verify_dir / "src"
    path = verify_dir / harness
    dirs = [str(path.parent.relative_to(verify_dir))]
    for name in INCLUDE_RE.findall(path.read_text(errors="replace")):
        if (path.parent / name).exists():
            continue
        found = sorted((p for p in src.rglob(Path(name).name) if str(p).endswith(name)),
                       key=lambda p: len(p.parts))
        if found:
            folder = str(found[0].parent.relative_to(verify_dir))
            for _ in Path(name).parent.parts:  # #include "sub/x.h" needs the folder above
                folder = str(Path(folder).parent)
            if folder not in dirs:
                dirs.append(folder)
    return dirs


# ---------------------------------------------------------------- fuzz and replay

AFL_ENV = ("AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "
           "AFL_NO_AFFINITY=1")


def sanitizer_env(jobs, symbols=False):
    """The sanitizer options and memory limits of every run, fuzzing and replay alike: a crash
    that needs a failed allocation is only seen again under the limit that made it fail. A failed
    allocation returns NULL, as it would without sanitizers, so code that checks it carries on
    and code that doesn't crashes. symbols only changes how a report is printed."""
    limit = instance_memory_mb(jobs)
    asan = (f"detect_leaks=0:allocator_may_return_null=1:abort_on_error=1:symbolize={int(symbols)}:"
            f"hard_rss_limit_mb={limit}:malloc_limit_mb={limit}:quarantine_size_mb=64")
    ubsan = "halt_on_error=1:abort_on_error=1" + (":print_stacktrace=1" if symbols else "")
    return f"ASAN_OPTIONS={asan} UBSAN_OPTIONS={ubsan}"


def fuzz_script(name, seconds, jobs):
    out, env = f"out/{name}", f"{AFL_ENV} {sanitizer_env(jobs)}"
    common = f"-i seeds/{name} -o {out} -V {seconds} -t 2000 -m none"
    cmds = ["mkdir -p out", f"rm -rf {out}",
            f"{env} afl-fuzz -M main {common} -c bin/{name}.cmplog -- bin/{name} > {out}.main.log 2>&1 &"]
    for i in range(1, jobs):
        cmds.append(f"{env} afl-fuzz -S s{i} {common} -- bin/{name} > {out}.s{i}.log 2>&1 &")
    return "\n".join([*cmds, "wait"])


def fuzz(verify_dir, name, seconds, log_path, jobs=1):
    """Fuzz one harness for this many seconds; jobs > 1 adds secondary instances. Each instance
    gets a share of the container's memory."""
    run(verify_dir, fuzz_script(name, seconds, jobs), log_path, cpus=jobs, timeout=seconds + 600)


REPLAY_SECONDS = 10


def replay_script(name, jobs, folder="replay", fault=None):
    """Run each input listed in <folder>/<name>.inputs once, into <folder>/<name>/<n>.log. The
    options are those of fuzzing, except that probes print. An input that fails runs again with
    readable stack traces; if it fails the same way again, that log is kept."""
    probes = "CSH_MODE=log" + (f" CSH_FAULT={int(fault)}" if fault is not None else "")
    command = f'timeout {REPLAY_SECONDS} "bin/$H" "$f" < /dev/null'
    return f"""H={shlex.quote(name)}; D={shlex.quote(folder)}
rm -rf "${{D:?}}/${{H:?}}"
mkdir -p "$D/$H"
i=0
while read -r f; do
  i=$((i+1)); log="$D/$H/$i.log"; status=0
  {probes} {sanitizer_env(jobs)} {command} > "$log" 2>&1 || status=$?
  if [ $status -ne 0 ]; then
    again=0
    {probes} {sanitizer_env(jobs, symbols=True)} {command} > "$log.again" 2>&1 || again=$?
    if [ $again -eq $status ]; then cat "$log.again" > "$log"; fi
  fi
  printf '\\nCSH exit %d\\n%s\\n' $status "$f" >> "$log"
done < "$D/$H.inputs"
"""


def fuzzed_inputs(verify_dir, name):
    """Everything the fuzzer kept or saved as a crash, relative to verify_dir."""
    out = verify_dir / "out" / name
    return sorted(str(p.relative_to(verify_dir)) for kind in ("queue", "crashes")
                  for p in out.glob(f"*/{kind}/id:*") if p.is_file())


def seed_inputs(verify_dir, name):
    return sorted(str(p.relative_to(verify_dir)) for p in (verify_dir / "seeds" / name).iterdir())


def replay(verify_dir, name, inputs, log_path, jobs, folder="replay", fault=None):
    """Run inputs once more, printing probe and sanitizer messages; returns read_replay's records.
    jobs is the number the fuzzing ran with: it decides the memory limit."""
    listed = verify_dir / folder / f"{name}.inputs"
    listed.parent.mkdir(parents=True, exist_ok=True)
    listed.write_text("".join(f"{i}\n" for i in inputs))
    run(verify_dir, replay_script(name, jobs, folder, fault), log_path)
    return read_replay(verify_dir, name, folder)


# ---------------------------------------------------------------- reading results

PROBE_RE = re.compile(r"^CSH (reach|hit) (\d+)(?:\.(\d+))?$", re.M)
FAULT_RE = re.compile(r"^CSH fault (\d+)$", re.M)
EXIT_RE = re.compile(r"^CSH exit (\d+)$", re.M)
SANITIZER_RE = re.compile(r"^(?:==\d+==)?ERROR: (\w+Sanitizer): ([\w-]+(?: of memory)?)"
                          r"|^(\S+:\d+:\d+): runtime error: (.*)$"
                          r"|^==\d+==(\w+Sanitizer): (hard rss limit exhausted)", re.M)
FRAME_RE = re.compile(r"^\s+#(\d+) 0x[0-9a-f]+ in (.+?) (\S+)(?: \(BuildId: \w+\))?$")
# Where the memory an error is about came from: `0x... allocated by thread T0 here:`
ORIGIN_RE = re.compile(r"\b(?:allocated|freed) by thread \S+.* here:$")
SIGNALLED = 128  # a shell's exit status for a process killed by signal n is 128 + n
TIMED_OUT = 124


def read_replay(verify_dir, name, folder="replay"):
    """One record per input: the probes it reached, the conditions (finding, number) it hit, how
    it ended, and its first sanitizer report."""
    return [read_log(path.read_text(errors="replace"))
            for path in sorted((verify_dir / folder / name).glob("*.log"), key=lambda p: int(p.stem))]


def read_log(text):
    record = {"input": text.rstrip("\n").split("\n")[-1], "status": _status(text), "error": None,
              **_probes(text), "fault": bool(FAULT_RE.search(text))}
    m = SANITIZER_RE.search(text)
    if m:
        stack, origins = _stacks(text[m.start():])
        if m.group(1):
            kind = f"{m.group(1)}: {m.group(2)}"
        elif m.group(3):
            kind = f"UBSan: {m.group(4)}"
            stack = stack or [("?", m.group(3))]
        else:
            kind = f"{m.group(5)}: {m.group(6)}"
        before = _probes(text[:m.start()])
        record["error"] = {"kind": kind, "frames": stack, "origins": origins,
                           "after_reach": sorted(before["reach"]), "after_hits": sorted(before["hit"])}
    elif crashed(record):
        record["error"] = {"kind": f"killed by signal {record['status'] - SIGNALLED}, no sanitizer report",
                           "frames": [], "origins": [],
                           "after_reach": sorted(record["reach"]), "after_hits": sorted(record["hit"])}
    return record


def crashed(record):
    return (record["status"] or 0) > SIGNALLED


def _status(text):
    """The exit status; None for logs of older versions, unless the driver said it finished."""
    m = EXIT_RE.findall(text)
    if m:
        return int(m[-1])
    return 0 if re.search(r"^Execution successful\.$", text, re.M) else None


def _probes(text):
    found = {"reach": set(), "hit": set()}
    for kind, finding, condition in PROBE_RE.findall(text):
        found[kind].add(int(finding) if kind == "reach" else (int(finding), int(condition or 0)))
    return found


def _stacks(report):
    """The project's frames of a report: the stack of the error, and the stacks of where its
    memory was allocated or freed. Frames below the fuzz entry are the fuzzer's driver."""
    stack, origins = [], []
    current, started = None, False
    for line in report.split("\n"):
        frame = FRAME_RE.match(line)
        if ORIGIN_RE.search(line):
            current = []
            origins.append(current)
            continue
        if not frame:
            if not line.strip():
                current = None  # a blank line ends a stack
            continue
        number, function, where = frame.groups()
        if number == "0" and not started:
            current, started = stack, True
        if current is None:
            continue
        if not (function.startswith(("__", "LLVMFuzzer")) or "compiler-rt" in where or "sanitizer" in where):
            current.append((function, where))
        if function == "LLVMFuzzerTestOneInput":
            current = None
    return stack, origins


def unreproduced(name, records):
    """Inputs the fuzzer saved as crashes that did not fail when replayed. They are not evidence
    of a bug, but not proof of its absence either: the crash may need the state left by earlier
    inputs, or something outside the program."""
    found = []
    for r in records:
        if "/crashes/" not in r["input"] or crashed(r) or r["error"]:
            continue
        if r["status"] is None:
            reason = "no error in the log; how it ended was not recorded"
        elif r["status"] == TIMED_OUT:
            reason = f"stopped after {REPLAY_SECONDS}s without an error"
        else:
            reason = f"ended with status {r['status']} and no error"
        signal = re.search(r"\bsig:(\d+)", r["input"])
        found.append({"harness": name, "input": r["input"], "signal": int(signal[1]) if signal else None,
                      "status": r["status"], "reason": reason})
    return found
