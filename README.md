# callsite-hunter

Find new call-site vulnerabilities in C/C++ by learning incorrect-usage patterns from past CVE patches.

A **call-site vulnerability** is a bug in how a function is called, not in the function itself:
the caller ignores an error return value (type I) or passes arguments it never checked (type II).
When a project fixes one such call, other calls to the same function, or to similar functions,
often have the same mistake. callsite-hunter learns the mistake from the fix and looks for it
in the project's latest code. It is based on the SimCall approach.

> **Status:** early development. Stages 1–3 (collect, select, scan) work; the others are being built.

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
| 4. Triage: rank findings for review | | planned |
| 5. Verify: fuzz findings to confirm them | | planned |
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
| `graph.json`, `cpg.bin` | the exported graph and Joern's code property graph |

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
