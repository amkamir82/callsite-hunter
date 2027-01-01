# callsite-hunter

Find new call-site vulnerabilities in C/C++ by learning incorrect-usage patterns from past CVE patches.

A **call-site vulnerability** is a bug in how a function is called, not in the function itself:
the caller ignores an error return value (type I) or passes arguments it never checked (type II).
When a project fixes one such call, other calls to the same function, or to similar functions,
often have the same mistake. callsite-hunter learns the mistake from the fix and looks for it
in the project's latest code. It is based on the SimCall approach.

> **Status:** early development. Stages 1–5 work; stage 6 (report) is being built.

## Pipeline

```
1 Collect ─► 2 Select ─► 3 Graph & scan ─► 4 Triage ─► 5 Verify ─► 6 Report
  past CVEs    call-site    latest version     human       fuzzing     human-approved,
  and fixes    fixes and    of the project     review      in a local  coordinated
               the pattern                                 sandbox     disclosure
```

| Stage | Command | Status |
|---|---|---|
| 1. Collect: find the project's CVEs and their fix commits | `callsite-hunter collect` | ✅ |
| 2. Select: keep call-site fixes, learn the incorrect-usage pattern | `callsite-hunter select` | ✅ |
| 3. Graph & scan: build a code property graph, find matching call sites | `callsite-hunter scan` | ✅ |
| 4. Triage: rank findings for review | `callsite-hunter triage` | ✅ |
| 5. Verify: fuzz findings to confirm them | `callsite-hunter verify` | ✅ |
| 6. Report: draft reports for maintainers | | planned |

Each stage writes its results to `work/<owner>__<repo>/<stage>/`, so a stage can be rerun or
inspected without redoing the ones before it.

## Setup

Requires Python 3.10+, git, and [Joern](https://joern.io) for stage 3 (it brings its own
Java runtime). Install Joern into `~/.local/share/joern/joern-cli`, or set `JOERN_HOME`:

```sh
mkdir -p ~/.local/share/joern && cd ~/.local/share/joern
curl -LO https://github.com/joernio/joern/releases/latest/download/joern-cli-linux-x86_64.zip
unzip joern-cli-linux-x86_64.zip
```

Stage 5 needs Docker; it builds an [AFL++](https://aflplus.plus) image once (about 3 GB).
Your user must be in the `docker` group (`sudo usermod -aG docker $USER`, then log in again).

```sh
pip install -e .
export GITHUB_TOKEN=<token>      # recommended: 5,000 GitHub requests/hour instead of 60
export NVD_API_KEY=<key>         # optional: faster NVD searches (free at nvd.nist.gov)
```

## Stage 1: collect

```sh
callsite-hunter collect libgd/libgd --keyword libgd --keyword "GD Graphics Library"
```

1. Clones the project (file contents are fetched only when needed).
2. Finds its CVEs in two places: NVD records whose references link to a commit in the project,
   and commit messages that name a CVE.
3. Picks one fix commit per CVE. A fix must change a C/C++ source file outside the tests.
   When there are several, commits on the default branch win over backports, then commits NVD
   links to; the same patch on several branches counts once. A merge commit linked from NVD
   stands for the commits of its pull request.
4. Runs [CVE-Datasets-Analyzer](https://github.com/amkamir82/CVE-Datasets-Analyzer) on the fixes
   to get each changed file and function before and after the fix, labeled with NVD data.
   Files in test folders don't count toward its one-source-file rule, since many fixes add a
   regression test.

`--keyword` sets the NVD search words (default: the repository name). `--skip-analyzer` stops
after step 3. NVD results are cached; `--refresh-nvd` searches again.

Output in `work/<owner>__<repo>/1-collect/`:

| File | Content |
|---|---|
| `candidates.json` | every CVE found, its commits and where they came from, the chosen fix or why none was chosen |
| `skipped.tsv` | CVEs without a usable fix commit, and why |
| `all_result.json` | the chosen fixes, in CVE-Datasets-Analyzer's input format |
| `analyzer/final/<CVE>/` | the analyzer's output: code before and after the fix, the patch, `info.json` |

## Stage 2: select

```sh
callsite-hunter select libgd/libgd
```

Compares each changed function before and after its fix (parsed with tree-sitter) and keeps
the fixes that repair a call site:

- **Type I:** the fix starts checking a value the call returns: its return value, directly
  (`if (gdGetBuf(buf, n, ctx) != n)`) or through a variable (`r = f(...); if (r < 0)`), or a
  value it writes through an argument (`gdGetInt(&idx.size, in); if (idx.size < 0)`). A pointer
  passed straight through (`gdGetWord(ncx, in); if (*ncx <= 0)`) counts when it is one of the
  caller's own pointer parameters.
- **Type II:** the fix adds a check on values a call takes as arguments, either around the call
  (`if (ch) f(vc, ch);`) or as an early exit before it (`if (color < 0) return; ... f(im, color);`).

The call must already exist before the fix, unchecked: fixes that add a new call or change a
function's prototype are out of scope. Only values the fix newly checks count, so when
`border < 0` becomes `border < 0 || color < 0`, only `color` is a checked argument.

Output in `work/<owner>__<repo>/2-select/`:

| File | Content |
|---|---|
| `patterns.json` | one pattern per callee and rule: type, the check (operator, what the return value is compared with, what happens on failure) or the guard and which arguments it checks, and the call sites it was learned from |
| `fixes.tsv` | every fix: call-site or out of scope, and why |

Stage 2 also learns checks on values a call writes through an argument
(`gdGetInt(&idx.size, in); if (idx.size < 0)`), and leaves out conditions that are new only
because the fix added `#if`/`#ifdef` branches.

## Stage 3: graph and scan

```sh
callsite-hunter scan libgd/libgd
```

1. Exports the latest commit of the default branch.
2. Builds its code property graph with Joern, without building the project. Feature macros the
   code tests (`HAVE_*`, `ENABLE_*`, `USE_*`, `WITH_*`) are all defined, so optional code such as
   `#if HAVE_LIBZ` is analysed too.
3. Exports the functions that call a pattern's callee into callsite-hunter's own graph schema
   (`callsite_hunter/graph.py`: syntax tree, control flow, data dependence). Another backend,
   such as LLVM, can produce the same schema later.
4. Checks every call of the callee against the pattern:

| Pattern | A call site is fine when |
|---|---|
| return value | it is tested by a condition (also through a variable, a macro such as `ReadOK`, or `while ((n = f()) != EOF)`), compared like the fix did; a count compared with the requested size may instead be used as the count actually read (`used += n`) |
| output argument | it is tested before being used as an index, size, loop bound or in arithmetic; copying or overwriting it is not a risky use, and a callee that checks it itself counts |
| arguments | each checked argument is constant, or a condition *guards* the call: it comes first on every path to the call (dominance) and one of its branches cannot reach the call |

Two things widen the search beyond the exact functions past fixes touched:

- **Short reads, a built-in rule.** It needs no CVE, so a project without one gets findings too: a
  function that fills a buffer and returns how much it got (`fread`, or the project's own
  readers), whose count nobody looks at, with a buffer that had no value before and is used after.
- **Similar functions.** A rule about a returned value is carried over to functions that fail in
  the same way and share at least two signs with the original: a name one word apart, opposite
  directions (get/put), the same kinds of parameters, the same calls inside, the same callers.
  It is dropped when fewer than 60% of the function's own callers follow it.

Precision rules, each covered by tests:

- **Callee summary.** If the callee checks the parameter itself (as `gdImageSetPixel` does with
  `color`), callers need no check.
- **Constants.** Literals, `sizeof` of types and arrays, and the project's numeric macros are
  evaluated: `sizeof(header)` matches `18` when `header` is `unsigned char[18]`.
- **scanf family.** The expected result is the number of conversions in the call's own format.
- **Arithmetic shape.** A guard against overflow in `w * 4 * h` only applies to sizes that
  multiply two or more variables, not to `n * sizeof(int)`.
- **Data flow.** Only values that actually reach a use count: a use after the value was
  overwritten doesn't, and variables derived from checked ones (`size = w * h`) are checked too.

Output in `work/<owner>__<repo>/3-scan/`:

| File | Content |
|---|---|
| `findings.json` | call sites that miss the check (`finding`) or check differently (`weak`), with the evidence and the CVEs the rule comes from |
| `sites.json` | every call site checked, with its verdict and why |
| `summary.tsv` | per pattern: call sites, ok, findings, weak, skipped |
| `graph.jsonl`, `cpg.bin` | the exported graph and Joern's code property graph |

## Stage 4: triage

```sh
callsite-hunter triage libgd/libgd                    # one project
callsite-hunter triage owner/a owner/b --top 50       # several, ranked together
```

**Ranking.** Findings are ordered by how unusual the call is (how many of the function's other
calls follow the rule, allowing for chance) and by what an unchecked value can do: first the
values followed as pointers or used as sizes and indexes, then other unchecked calls, then calls
with a check that may not be enough, then calls whose result nothing uses, then rules that fail
on their own fix. At most five calls of one function come in a row, every place has a written
reason, and nothing is hidden.

Puts the scan's findings and the fuzzing results together and suggests what to do with each:
`vulnerability` (report privately), `bug` (report as an issue), `ignore`, or `needs-verify`.
It can run before stage 5 (everything is `needs-verify`) and again after it.

For each item it gathers the evidence a reviewer needs:

- the CVEs the rule was learned from, with their CVSS score, CWE and description;
- whether untrusted input reaches the function (from a fuzz harness or a public function
  that takes a buffer, along the call graph);
- what fuzzing showed: reached, condition hit, sanitizer errors, and for how long it ran;
- what happens next: whether the buffers a call fills are used afterwards, or where the value
  of a failing expression goes;
- the code around the line.

Sanitizer errors fuzzing found outside any finding are triaged too. The review is written to
`work/<owner>__<repo>/4-triage/review.md` (for several projects: `work/triage/`), with a page for
each of the first findings: the original fix, the function, the callee and its other callers. Fill
in the decision box of each and run triage again; decisions are saved and kept.

## Stage 5: verify

```sh
callsite-hunter verify libgd/libgd --time 10m --jobs 4
callsite-hunter verify libgd/libgd --finding 1 --focus     # one finding, coverage near it only
```

Fuzzes each finding's call site with [AFL++](https://aflplus.plus), AddressSanitizer and
UndefinedBehaviorSanitizer, in a Docker container with no network access.

1. **Harness.** A harness turns the fuzzer's bytes into a call into the library. In order of
   preference: the project's own harness (a file with `LLVMFuzzerTestOneInput`) if the call
   graph shows it reaches the finding's function; a generated one for a public function that
   takes a buffer and its size (`gdImageCreateFromBmpPtr(int size, void *data)`); otherwise a
   skeleton in `harnesses/todo_<function>.c` that lists where to start. Save the finished
   harness as `harnesses/<function>.c` and it is used from then on.
2. **Probe.** In a copy of the source, the call site gets a probe that records that the call
   ran and whether the condition the CVE fix guards against happened, leaving out what the
   site already checks. `if (read_block(buf, 16, f) < 0)` gets the probe "returned 0 to 15
   bytes": a short read the code lets through. Size arithmetic such as `w * h * 8` is checked
   for overflow. The probe is an ordinary branch, so the fuzzer keeps inputs that reach it;
   behaviour and line numbers are unchanged.
3. **Build and fuzz.** The library is built twice (sanitizers, and AFL++ CmpLog for magic
   numbers and checksums) with `recipe.sh`, which is written for CMake, autotools or make
   projects and can be edited. Seeds come from the harness's corpus or the project's files
   of the right type. `--focus` measures coverage only in the functions on the way to the
   findings (AFL++ allowlist).
4. **Replay.** Every input the fuzzer kept runs once more, printing probe and sanitizer messages.

| Verdict | Meaning |
|---|---|
| `no-harness` | nothing reaches the function yet; write the harness |
| `not-reached` | the call never ran: better seeds, more time or a closer harness |
| `reached` | the call ran, the condition never happened: probably safe |
| `condition-hit` | the condition happens and the code goes on with that value |
| `memory-error` | a sanitizer error follows the condition |
| `reached-untested` | the call ran, but the probe had no condition to test |
| `no-probe`, `no-seeds` | no probe could be placed, or there is no input to start from |

Sanitizer errors that no finding explains are listed too: bugs found on the way.
Output in `work/<owner>__<repo>/5-verify/`: `targets.json` (verdicts, call chains, probe
conditions), `other-errors.json`, `evidence/` (inputs that show each result), `harnesses/`,
`recipe.sh` and `verify.log`.

## Benchmark

```sh
callsite-hunter bench --inputs work
```

Measures the tool on the fixes it learned from. **Gate:** each rule must flag the call before its
fix and be silent after it; rules that fail rank last. **Cross-bug recall:** with rules from
earlier fixes only, how many later bugs would have been found? `--compare DIR` lists what changed
against an earlier run.

## Responsible use

callsite-hunter is meant to help maintainers fix bugs. Findings that may be security
vulnerabilities must be reported privately to the project (its security policy, a GitHub
private security advisory or its security contact) and kept private until a fix is released.
Never commit findings to a public repository: the `work/` folder is git-ignored for this reason.
Run fuzzing only on your own machine against code you have built yourself.

## Development

```sh
pip install -e ".[dev]"
python -m unittest      # tests need no network
ruff check .
```
