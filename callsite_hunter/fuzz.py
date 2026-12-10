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
    """
    recipe = verify_dir / "recipe.sh"
    if not recipe.exists():
        recipe.write_text(default_recipe(verify_dir / "src"))
    allow = ""
    if focus:
        (verify_dir / "allowlist.txt").write_text("".join(f"fun: {f}\n" for f in sorted(focus)))
        allow = "export AFL_LLVM_ALLOWLIST=/work/allowlist.txt"
    parts = ["mkdir -p bin"]
    for variant, env in VARIANTS.items():
        suffix = "" if variant == "asan" else ".cmplog"
        link = []
        for name, path in harnesses.items():
            includes = " ".join(f"-I{shlex.quote(d)}" for d in harness_includes(verify_dir, path))
            link.append(f'"$CC" $CFLAGS -fsanitize=fuzzer {includes} $(find "$BUILD" -name "*.h" '
                        f'-printf "-I%h\\n" | sort -u) {shlex.quote(str(path))} '
                        f'-Wl,--start-group $(find "$BUILD" -name "*.a") -Wl,--end-group '
                        f'-Wl,--as-needed {LIBS} -o bin/{name}{suffix}')
        parts.append(f'( {env}; {allow}\n'
                     f'  export CC=afl-clang-fast CXX=afl-clang-fast++ CFLAGS="{CFLAGS}" CXXFLAGS="{CFLAGS}" '
                     f'JOBS={jobs} '
                     f'BUILD=build/{variant}\n'
                     f'  rm -rf "$BUILD" && mkdir -p "$BUILD"\n'
                     f'  bash -euo pipefail recipe.sh\n  ' + "\n  ".join(link) + "\n)")
    run(verify_dir, "\n".join(parts), log_path, cpus=jobs)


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

FUZZ_ENV = ("AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "
            "AFL_NO_AFFINITY=1 "
            "ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=1:symbolize=0 "
            "UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1")


def fuzz(verify_dir, name, seconds, log_path, jobs=1):
    """Fuzz one harness for this many seconds; jobs > 1 adds secondary instances. Each instance
    gets a share of the container's memory. A failed allocation returns NULL, as it would without
    sanitizers, so code that checks it carries on and code that doesn't crashes."""
    out = f"out/{name}"
    limit = instance_memory_mb(jobs)
    env = FUZZ_ENV.replace("symbolize=0", f"symbolize=0:hard_rss_limit_mb={limit}:"
                                          f"malloc_limit_mb={limit}:quarantine_size_mb=64")
    common = f"-i seeds/{name} -o {out} -V {seconds} -t 2000 -m none"
    cmds = [f"rm -rf {out}", f"{env} afl-fuzz -M main {common} -c bin/{name}.cmplog -- bin/{name} "
                             f"> {out}.main.log 2>&1 &"]
    for i in range(1, jobs):
        cmds.append(f"{env} afl-fuzz -S s{i} {common} -- bin/{name} > {out}.s{i}.log 2>&1 &")
    cmds.append("wait")
    run(verify_dir, "mkdir -p out\n" + "\n".join(cmds), log_path, cpus=jobs, timeout=seconds + 600)


REPLAY = r'''
mkdir -p "replay/$H"
find "out/$H" \( -path "*/queue/id:*" -o -path "*/crashes/id:*" \) -type f > "replay/$H.inputs" || true
i=0
while read -r f; do
  i=$((i+1))
  CSH_MODE=log UBSAN_OPTIONS=print_stacktrace=1 \
  ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:symbolize=1 \
    timeout 10 "bin/$H" "$f" > "replay/$H/$i.log" 2>&1 || true
  echo "$f" >> "replay/$H/$i.log"
done < "replay/$H.inputs"
'''


def replay(verify_dir, name, log_path):
    """Run every kept and crashing input once more, printing probe and sanitizer messages."""
    run(verify_dir, f"H={shlex.quote(name)}\nrm -rf replay/{name}\n" + REPLAY, log_path)


# ---------------------------------------------------------------- reading results

PROBE_RE = re.compile(r"^CSH (reach|hit) (\d+)$", re.M)
SANITIZER_RE = re.compile(r"^(?:==\d+==)?ERROR: (\w+Sanitizer): ([\w-]+(?: of memory)?)"
                          r"|^(\S+:\d+:\d+): runtime error: (.*)$", re.M)
FRAME_RE = re.compile(r"^\s+#(\d+) 0x[0-9a-f]+ in (\S+) (\S+)$", re.M)


def read_replay(verify_dir, name):
    """One record per input: the probes it reached and hit, and its first sanitizer report."""
    records = []
    folder = verify_dir / "replay" / name
    for path in sorted(folder.glob("*.log"), key=lambda p: int(p.stem)):
        text = path.read_text(errors="replace")
        lines = text.rstrip("\n").split("\n")
        record = {"input": lines[-1], "reach": set(), "hit": set(), "error": None}
        for m in PROBE_RE.finditer(text):
            record["reach" if m.group(1) == "reach" else "hit"].add(int(m.group(2)))
        m = SANITIZER_RE.search(text)
        if m:
            frames = []
            for _, fn, loc in FRAME_RE.findall(text[m.start():]):
                frames.append((fn, loc))
                if fn == "LLVMFuzzerTestOneInput":  # below it is the fuzzer's driver
                    break
            own = [f for f in frames if not f[0].startswith(("__", "LLVMFuzzer"))
                   and "compiler-rt" not in f[1] and "sanitizer" not in f[1]]
            if m.group(1):
                kind = f"{m.group(1)}: {m.group(2)}"
            else:
                kind = f"UBSan: {m.group(4)}"
                own = own or [("?", m.group(3))]
            hits_before = {int(h) for h in re.findall(r"^CSH hit (\d+)$", text[:m.start()], re.M)}
            record["error"] = {"kind": kind, "frames": own[:5], "after_hits": sorted(hits_before)}
        records.append(record)
    return records
