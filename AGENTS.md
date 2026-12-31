# Working on callsite-hunter

Rules for every agent (and person) who works on this repository. Read all of it before you start.

## What we want

callsite-hunter learns how a call goes wrong from past CVE fixes and looks for the same mistake
elsewhere. **The goal is real bugs that maintainers accept and fix.** A finding nobody can defend
costs a maintainer's time, so we care about two numbers, always together:

- **Precision:** of the findings a person reads first (the top 50), how many are real?
- **Recall:** of the known bugs in the benchmark, how many does the tool find again?

A change that improves one by quietly damaging the other is not an improvement.

## Principles

1. **Measure, then claim.** Report numbers from a run you did, with the command. "Should be better"
   is not a result. If something got worse or did not work, say so; that is useful.
2. **Every rule must pass its own fix.** A learned rule flags the call before the fix and is silent
   after it. A rule that cannot do that produces no findings.
3. **A guard must be enough, not just present.** When a check exists but may not be sufficient, say
   "guard present, sufficiency unknown". Do not drop the site.
4. **Rank, don't hide.** Doubt lowers a finding's rank with a written reason. Only a proof that the
   call is safe removes it.
5. **"Not triggered" is not "false".** Reached, tested, triggered and harmful are different states.
6. **Language models propose, deterministic code decides.** A model never discards a finding.
7. **Do not tune to the answers.** Never special-case a project, CVE or function name to make a
   benchmark case pass. Say which cases you looked at while developing.
8. **Simple code.** Small functions, plain names, comments that say why. Match the style around you.
   No new dependency without a strong reason.

## Never

- **Never publish a finding or a hint of one.** This repository is public. No project file, line or
  function that belongs to an unreported finding may appear in code, comments, tests, fixtures,
  commit messages or docs. Use neutral, invented examples. Public CVEs may be named.
- **Never push**, open issues or pull requests, or contact a project. The owner does that.
- **Never write into `work/`** of the main checkout. It holds results we keep. Copy what you need.
- **Never put findings or project details in web searches** or requests. General terms only.
- **Never print, store or commit tokens.** `~/.config/callsite-hunter/env` may be sourced when a
  stage needs GitHub access; its values are never shown.
- **No exploit development.** We show that a check is missing and matters; we do not weaponise it.
- Run target code only in Docker with no network and memory limits.

## Working in parallel

- Work in your own git worktree and branch. Edit only the files you own; if you need a change in
  someone else's file, write it in your report instead.
- Big outputs go in your own run folder, never in the repository.
- The machine has 14 GB of RAM and 20 cores. Joern may use several GB: hold the lock while you run
  it, `flock <lock file> <command>`. One Joern or fuzzing job at a time across all agents.
- Don't start other agents.

## Before you say you are done

```sh
python -m unittest          # all tests pass
ruff check .                # no warnings
git diff master | less      # read your own diff: hints of findings? leftovers? special cases?
```

Commit in small steps with short, simple messages, under the configured git user, with no
co-author or tool line.

Your report says: what changed and why, the numbers before and after with the commands, what you
could not do, what you are unsure of, and anything that needs a change in another area.

## Where things are

| Path | Content |
|---|---|
| `callsite_hunter/collect.py`, `nvd.py`, `git.py` | stage 1: CVEs and their fix commits |
| `callsite_hunter/select.py`, `csyntax.py` | stage 2: learn a rule from a fix (tree-sitter) |
| `callsite_hunter/backends/`, `graph.py`, `match.py`, `scan.py` | stage 3: code property graph, match call sites |
| `callsite_hunter/triage.py` | stage 4: evidence, ranking, review page |
| `callsite_hunter/harness.py`, `probe.py`, `fuzz.py`, `verify.py` | stage 5: harness, probe, fuzz, replay |
| `.claude/skills/` | how to do common tasks here |
| `work/` | private results, git-ignored |

Words we use: **type I** = a returned value or output argument is not checked; **type II** = an
argument is not checked before the call; **site** = one call checked against one rule; **finding** =
a site that breaks the rule; **deviance** = how unusual a site is among all calls of that function.
