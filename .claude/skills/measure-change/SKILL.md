---
name: measure-change
description: Measure what a change to callsite-hunter does to patterns, findings and recall. Use before claiming any improvement.
---
1. **Copy, never touch, the kept results.** Copy the stages you need from the main checkout's
   `work/<project>/` into your run folder and pass it with `--workdir <folder>` (it goes before the
   subcommand: `python -m callsite_hunter --workdir W scan owner/repo`, run from your worktree).
2. **Get the baseline from unchanged code** on the same input. Old files in `work/` may come from
   older code, so don't assume they are the baseline.
3. **Compare rows, not totals.** Key a site by file, line, callee and pattern. List what appeared,
   what vanished and what changed verdict. Equal totals can hide opposite changes.
4. **Read a sample** of at least 10 changed rows (all, if fewer) in the source, and label each:
   correct change, wrong change, unclear.
5. **Check recall** on the benchmark, if it exists: no known bug may be lost without a stated reason.
6. **Report** a small table with before, after and the sample's labels, plus the commands.

Reusing a graph: stage 3 rebuilds it when the commit, feature flags or exporter change. Changes to
`match.py` or `scan.py` alone reuse the exported graph and need no Joern run.
