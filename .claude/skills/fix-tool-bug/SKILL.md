---
name: fix-tool-bug
description: Fix a bug in callsite-hunter itself, test first. Use for any defect in learning, matching, ranking or verification.
---
1. **Reproduce it** in a unit test with a small invented example. Run it and see it fail for the
   reason you expect. If it passes, the bug report is wrong: say so and stop.
2. **Look for siblings.** Search for the same mistake elsewhere in the files you own.
3. **Fix the cause**, in the smallest clear way. No special case for one project or function.
4. **Run everything:** `python -m unittest` and `ruff check .`
5. **Measure the effect** on real data with the `measure-change` skill. A fix that changes no result
   is fine; a fix that changes many needs a look at a sample of what changed.
6. **Commit** the test and the fix together with a short message.
